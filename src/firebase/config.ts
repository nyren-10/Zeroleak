import { initializeApp, getApps, type FirebaseApp } from 'firebase/app';
import { getAI, GoogleAIBackend, type AI } from 'firebase/ai';
import { initializeAppCheck, CustomProvider, ReCaptchaV3Provider, type AppCheck } from 'firebase/app-check';
import { getAuth, type Auth } from 'firebase/auth';
import { getFirestore, type Firestore } from 'firebase/firestore';
import { getRemoteConfig, type RemoteConfig } from 'firebase/remote-config';

const firebaseConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY || '',
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN || '',
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID || '',
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET || '',
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID || '',
  appId: import.meta.env.VITE_FIREBASE_APP_ID || '',
};

export function isFirebaseConfigured(): boolean {
  return Boolean(firebaseConfig.apiKey && firebaseConfig.projectId && firebaseConfig.appId);
}

let appInstance: FirebaseApp | null = null;
let aiInstance: AI | null = null;
let authInstance: Auth | null = null;
let dbInstance: Firestore | null = null;
let rcInstance: RemoteConfig | null = null;
let appCheckInstance: AppCheck | null = null;

export function getFirebaseApp(): FirebaseApp | null {
  if (!isFirebaseConfigured()) return null;
  if (appInstance) return appInstance;
  appInstance = getApps().length > 0 ? getApps()[0] : initializeApp(firebaseConfig);

  // Configure App Check with Debug Token support (accepted by hackathon & required for MV3 extensions)
  try {
    const debugTokenEnv = import.meta.env.VITE_FIREBASE_APPCHECK_DEBUG_TOKEN;
    if (typeof self !== 'undefined') {
      (self as unknown as Record<string, unknown>).FIREBASE_APPCHECK_DEBUG_TOKEN =
        debugTokenEnv && debugTokenEnv !== 'true' ? debugTokenEnv : true;
    }
    const siteKey =
      import.meta.env.VITE_FIREBASE_RECAPTCHA_SITE_KEY ||
      '6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI';
    if (!appCheckInstance) {
      appCheckInstance = initializeAppCheck(appInstance, {
        // Firebase handles the debug-token exchange. Its reCAPTCHA provider
        // still injects a remote script during initialization, even in debug mode.
        provider: globalThis.location?.protocol === 'chrome-extension:'
          ? new CustomProvider({
              getToken: async () => {
                throw new Error('Extension App Check requires a registered debug token.');
              },
            })
          : new ReCaptchaV3Provider(siteKey),
        isTokenAutoRefreshEnabled: true,
      });
    }
  } catch (err) {
    console.warn('[ZeroLeak] App Check initialization warning:', err);
  }

  return appInstance;
}

export function getFirebaseAI(): AI | null {
  const app = getFirebaseApp();
  if (!app) return null;
  if (!aiInstance) {
    aiInstance = getAI(app, { backend: new GoogleAIBackend() });
  }
  return aiInstance;
}

export function getFirebaseAuth(): Auth | null {
  const app = getFirebaseApp();
  if (!app) return null;
  if (!authInstance) {
    authInstance = getAuth(app);
  }
  return authInstance;
}

export function getFirebaseDb(): Firestore | null {
  const app = getFirebaseApp();
  if (!app) return null;
  if (!dbInstance) {
    dbInstance = getFirestore(app);
  }
  return dbInstance;
}

export function getFirebaseRemoteConfig(): RemoteConfig | null {
  const app = getFirebaseApp();
  if (!app) return null;
  if (!rcInstance) {
    rcInstance = getRemoteConfig(app);
    rcInstance.settings.minimumFetchIntervalMillis = 60_000;
    rcInstance.defaultConfig = {
      zeroleak_cloud_model: 'gemini-3.5-flash-lite',
      zeroleak_fallback_model: 'gemini-3.5-flash-lite',
      zeroleak_sensitivity: 'standard',
      zeroleak_enable_mosaic_audit: true,
    };
  }
  return rcInstance;
}
