// Google sign-in and email invites, through Firebase (Auth + Firestore).
//
// The config is public by design (Firebase's own docs say so): what keeps data private is
// the Firestore security rules, which live in the private site-data repo with the admin's
// address. Set it as the PUBLIC_FIREBASE_CONFIG Actions variable (and, for a local build,
// through .env.1password): paste the firebaseConfig object from the Firebase console, as
// JSON or as the console's own JavaScript. With it unset, sign-in is simply hidden and the
// passwords work as before.

export type FirebaseConfig = {
  apiKey: string;
  authDomain: string;
  projectId: string;
  appId: string;
  storageBucket?: string;
  messagingSenderId?: string;
};

const FIELDS = ['apiKey', 'authDomain', 'projectId', 'appId', 'storageBucket', 'messagingSenderId'] as const;

// Reads `key: "value"` pairs, so the console's `{ apiKey: "…", … }` works as well as JSON.
function parse(text: string): FirebaseConfig {
  const out: Record<string, string> = {};
  for (const m of text.matchAll(/["']?(\w+)["']?\s*:\s*["']([^"']*)["']/g)) {
    if ((FIELDS as readonly string[]).includes(m[1])) out[m[1]] = m[2];
  }
  const c = out as FirebaseConfig;
  if (!c.apiKey || !c.projectId || !c.appId) throw new Error('PUBLIC_FIREBASE_CONFIG needs apiKey, projectId and appId.');
  // The sign-in pop-up runs on this host, so it's named in the page's security policy:
  // only a Firebase-owned host is accepted here.
  if (!/^[a-z0-9-]+\.(firebaseapp\.com|web\.app)$/.test(c.authDomain ?? '')) {
    throw new Error('PUBLIC_FIREBASE_CONFIG authDomain must be <project>.firebaseapp.com or <project>.web.app.');
  }
  return c;
}

const raw = (import.meta.env.PUBLIC_FIREBASE_CONFIG ?? '').trim();
export const firebaseConfig: FirebaseConfig | null = raw ? parse(raw) : null;

// What the pages that use it may reach. "session" pages only refresh a sign-in and read the
// database; the sign-in page also loads Google's pop-up helper and the sign-in frame.
export const authHosts = firebaseConfig
  ? {
      connect: ['https://identitytoolkit.googleapis.com', 'https://securetoken.googleapis.com', 'https://firestore.googleapis.com'],
      script: ['https://apis.google.com'],
      frame: [`https://${firebaseConfig.authDomain}`],
    }
  : null;
