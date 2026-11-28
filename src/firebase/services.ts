import {
  onAuthStateChanged,
  signInAnonymously,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  signOut,
  type User,
} from 'firebase/auth';
import {
  doc,
  getDoc,
  setDoc,
  increment,
  serverTimestamp,
} from 'firebase/firestore';
import { fetchAndActivate, getBoolean, getString } from 'firebase/remote-config';
import {
  getFirebaseAuth,
  getFirebaseDb,
  getFirebaseRemoteConfig,
} from './config';
import { DEFAULT_POLICY } from '../ai/hybridEngine';
import type {
  CustomRule,
  ProtectionStats,
  RemotePolicyConfig,
} from '../shared/types';

export function subscribeAuth(cb: (user: User | null) => void): () => void {
  const auth = getFirebaseAuth();
  if (!auth) {
    cb(null);
    return () => {};
  }
  return onAuthStateChanged(auth, cb);
}

export async function loginAnonymously(): Promise<User | null> {
  const auth = getFirebaseAuth();
  if (!auth) return null;
  const res = await signInAnonymously(auth);
  return res.user;
}

export async function loginWithEmail(email: string, pass: string): Promise<User | null> {
  const auth = getFirebaseAuth();
  if (!auth) return null;
  try {
    const res = await signInWithEmailAndPassword(auth, email, pass);
    return res.user;
  } catch {
    const res = await createUserWithEmailAndPassword(auth, email, pass);
    return res.user;
  }
}

export async function logoutFirebase(): Promise<void> {
  const auth = getFirebaseAuth();
  if (!auth) return;
  await signOut(auth);
}

/**
 * Fetches dynamic model names and privacy sensitivity thresholds from Firebase Remote Config.
 */
export async function fetchRemotePolicy(): Promise<RemotePolicyConfig> {
  const rc = getFirebaseRemoteConfig();
  if (!rc) return DEFAULT_POLICY;

  try {
    await fetchAndActivate(rc);
    const sensitivityRaw = getString(rc, 'zeroleak_sensitivity');
    return {
      cloudModelName:
        getString(rc, 'zeroleak_cloud_model') || DEFAULT_POLICY.cloudModelName,
      fallbackModelName:
        getString(rc, 'zeroleak_fallback_model') || DEFAULT_POLICY.fallbackModelName,
      sensitivityLevel: sensitivityRaw === 'strict' ? 'strict' : 'standard',
      enableMosaicAudit: getBoolean(rc, 'zeroleak_enable_mosaic_audit'),
      minPromptLengthForAi: DEFAULT_POLICY.minPromptLengthForAi,
    };
  } catch {
    return DEFAULT_POLICY;
  }
}

/**
 * Syncs ONLY user-defined custom watchlist keywords and anonymized counters to Firestore.
 * Raw prompts and secret values NEVER leave the browser.
 */
export async function loadUserWatchlistAndStats(uid: string): Promise<{
  rules: CustomRule[];
  stats: ProtectionStats;
}> {
  const db = getFirebaseDb();
  const emptyStats: ProtectionStats = {
    totalPromptsProtected: 0,
    totalSecretsMasked: 0,
    onDeviceScans: 0,
    cloudAudits: 0,
    responsesRestored: 0,
  };
  if (!db) return { rules: [], stats: emptyStats };

  try {
    const ref = doc(db, 'users', uid);
    const snap = await getDoc(ref);
    if (!snap.exists()) return { rules: [], stats: emptyStats };
    const data = snap.data();
    return {
      rules: Array.isArray(data.watchlist) ? (data.watchlist as CustomRule[]) : [],
      stats: {
        totalPromptsProtected: Number(data.totalPromptsProtected || 0),
        totalSecretsMasked: Number(data.totalSecretsMasked || 0),
        onDeviceScans: Number(data.onDeviceScans || 0),
        cloudAudits: Number(data.cloudAudits || 0),
        responsesRestored: Number(data.responsesRestored || 0),
      },
    };
  } catch {
    return { rules: [], stats: emptyStats };
  }
}

export async function saveUserWatchlist(uid: string, rules: CustomRule[]): Promise<void> {
  const db = getFirebaseDb();
  if (!db) return;
  const ref = doc(db, 'users', uid);
  await setDoc(
    ref,
    { watchlist: rules, updatedAt: serverTimestamp() },
    { merge: true }
  );
}

export async function incrementProtectionStats(
  uid: string | null,
  deltas: Partial<ProtectionStats>
): Promise<void> {
  const db = getFirebaseDb();
  if (!db || !uid) return;
  try {
    const ref = doc(db, 'users', uid);
    const payload: Record<string, unknown> = { updatedAt: serverTimestamp() };
    if (deltas.totalPromptsProtected)
      payload.totalPromptsProtected = increment(deltas.totalPromptsProtected);
    if (deltas.totalSecretsMasked)
      payload.totalSecretsMasked = increment(deltas.totalSecretsMasked);
    if (deltas.onDeviceScans) payload.onDeviceScans = increment(deltas.onDeviceScans);
    if (deltas.cloudAudits) payload.cloudAudits = increment(deltas.cloudAudits);
    if (deltas.responsesRestored)
      payload.responsesRestored = increment(deltas.responsesRestored);
    await setDoc(ref, payload, { merge: true });
  } catch {
    // Non-blocking telemetry
  }
}
