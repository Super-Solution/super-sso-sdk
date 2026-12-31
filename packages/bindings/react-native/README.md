# @supersolutions/super-sso-react-native

Super SSO for React Native and Expo. The system browser shows the sign-in page,
so your app never sees the password.

```sh
npx expo install expo-web-browser expo-secure-store expo-crypto
```

```tsx
import * as Crypto from "expo-crypto";
import * as SecureStore from "expo-secure-store";
import * as WebBrowser from "expo-web-browser";
import { createNativeSession, SignedIn, SignedOut, SignIn, SuperSSOProvider, UserButton } from "@supersolutions/super-sso-react-native";

const session = createNativeSession({ issuer, clientId, redirectUri: "yourapp://callback", WebBrowser, SecureStore, Crypto });

<SuperSSOProvider session={session}>
  <SignedOut><SignIn /></SignedOut>
  <SignedIn><UserButton /></SignedIn>
</SuperSSOProvider>;
```

Register `yourapp://callback` on a public app. Components take `style` and
`textStyle`. `createNativeClient` is the sign-in without components.
