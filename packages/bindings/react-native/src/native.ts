// Sign-in for React Native and Expo. The system browser shows the sign-in page;
// the app never sees the password. Pass in the Expo modules:
// `expo-web-browser`, `expo-secure-store` and `expo-crypto`.
import { createAuthClient, SignInError, type AuthClient, type AuthClientOptions, type ClientUser, type TokenStorage } from "@supersolutions/super-sso-client";

export { SignInError };

/** `expo-web-browser` */
export interface WebBrowserModule {
  openAuthSessionAsync(url: string, redirectUrl: string): Promise<{ type: string; url?: string }>;
}

export interface NativeClient extends Omit<AuthClient, "signOut"> {
  /** The user, or null when they closed the page. */
  signIn(options?: { organization?: string }): Promise<ClientUser | null>;
  signOut(): Promise<void>;
}

export type NativeClientOptions = Omit<AuthClientOptions, "storage"> & {
  WebBrowser: WebBrowserModule;
  /** `expo-secure-store`, unless `storage` is given. */
  SecureStore?: any;
  /** `expo-crypto`; needed where `crypto.subtle` is missing. */
  Crypto?: any;
  storage?: TokenStorage;
};

// Keychain entries larger than about 2 KB are unreliable, so split.
const PIECE = 1800;
const safe = (key: string) => key.replace(/[^A-Za-z0-9._-]/g, "_");

export function secureStorage(SecureStore: any): TokenStorage {
  const get = async (key: string) => {
    const count = Number(await SecureStore.getItemAsync(safe(key)));
    if (!count) return null;
    let value = "";
    for (let i = 0; i < count; i += 1) {
      const piece = await SecureStore.getItemAsync(`${safe(key)}.${i}`);
      if (piece === null) return null;
      value += piece;
    }
    return value;
  };
  const remove = async (key: string) => {
    const count = Number(await SecureStore.getItemAsync(safe(key)));
    await SecureStore.deleteItemAsync(safe(key));
    for (let i = 0; i < count; i += 1) await SecureStore.deleteItemAsync(`${safe(key)}.${i}`);
  };
  const set = async (key: string, value: string) => {
    await remove(key);
    const count = Math.ceil(value.length / PIECE);
    for (let i = 0; i < count; i += 1) {
      await SecureStore.setItemAsync(`${safe(key)}.${i}`, value.slice(i * PIECE, (i + 1) * PIECE));
    }
    // Written last: a half-written value reads as absent.
    await SecureStore.setItemAsync(safe(key), String(count));
  };
  return { get, set, remove };
}

export function createNativeClient({ WebBrowser, SecureStore, Crypto, storage, ...options }: NativeClientOptions): NativeClient {
  if (!WebBrowser) throw new Error("super-sso: pass `WebBrowser` from expo-web-browser");
  const client = createAuthClient({
    ...options,
    storage: storage ?? secureStorage(SecureStore),
    ...(Crypto
      ? {
          randomBytes: (length: number) => Crypto.getRandomBytes(length),
          sha256: async (text: string) => {
            const encoded = await Crypto.digestStringAsync(Crypto.CryptoDigestAlgorithm.SHA256, text, {
              encoding: Crypto.CryptoEncoding.BASE64,
            });
            return Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
          },
        }
      : {}),
  });

  return {
    ...client,
    /** The user, or null when they closed the page. */
    async signIn({ organization }: { organization?: string } = {}) {
      const address = await client.authorizationUrl(organization ? { organization } : {});
      const result = await WebBrowser.openAuthSessionAsync(address, client.redirectUri);
      if (result.type !== "success") return null;
      return (await client.completeSignIn(result.url!)).user;
    },
    async signOut() {
      const address = await client.signOut({ returnTo: client.redirectUri });
      if (address) await WebBrowser.openAuthSessionAsync(address, client.redirectUri);
    },
  };
}
