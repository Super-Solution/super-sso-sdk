// An Expo app. `npx expo install expo-web-browser expo-secure-store expo-crypto`,
// then pass the three modules in:
//
//   import * as WebBrowser from "expo-web-browser";
//   import * as SecureStore from "expo-secure-store";
//   import * as Crypto from "expo-crypto";
//   <App WebBrowser={WebBrowser} SecureStore={SecureStore} Crypto={Crypto} />
import {
  createNativeSession,
  OrganizationSwitcher,
  SignedIn,
  SignedOut,
  SignIn,
  SuperSSOProvider,
  UserButton,
  useUser,
  type WebBrowserModule,
} from "@supersolutions/super-sso-react-native";
import { useState } from "react";
import { Text, View } from "react-native";

function Who() {
  const { user } = useUser();
  return <Text>{user?.email}</Text>;
}

export default function App(modules: { WebBrowser: WebBrowserModule; SecureStore: unknown; Crypto: unknown }) {
  const [session] = useState(() =>
    createNativeSession({
      issuer: "https://sso.example.com/p/your-project",
      clientId: "your-public-app",
      redirectUri: "yourapp://callback",
      ...modules,
    }),
  );
  return (
    <SuperSSOProvider session={session}>
      <View style={{ padding: 24, gap: 12 }}>
        <SignedOut>
          <SignIn />
        </SignedOut>
        <SignedIn>
          <Who />
          <OrganizationSwitcher />
          <UserButton />
        </SignedIn>
      </View>
    </SuperSSOProvider>
  );
}
