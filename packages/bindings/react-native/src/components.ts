// The same controls as the web ones, as React Native views.
import { createElement as h, useState, type ReactNode } from "react";
import { Linking, Pressable, Text, View, type StyleProp, type TextStyle, type ViewStyle } from "react-native";
import { useOrganization, useOrganizations, useSuperSSO, useUser } from "@supersolutions/super-sso-react/headless";

export interface Looks {
  style?: StyleProp<ViewStyle>;
  textStyle?: StyleProp<TextStyle>;
}

const accent = "#6d4aff";
const row: ViewStyle = { paddingVertical: 10, paddingHorizontal: 14 };

function item(label: string, onPress: () => unknown, looks: Looks, extra: Record<string, unknown> = {}) {
  return h(
    Pressable,
    { accessibilityRole: "button", onPress: () => void onPress(), style: [row, looks.style], ...extra },
    h(Text, { style: looks.textStyle }, label),
  );
}

export function SignIn({ organization, children, style, textStyle }: { organization?: string; children?: ReactNode } & Looks) {
  const { session, labels } = useSuperSSO();
  return h(
    Pressable,
    {
      accessibilityRole: "button",
      onPress: () => void session.signIn(organization ? { organization } : {}),
      style: [row, { backgroundColor: accent, borderRadius: 8, alignItems: "center" }, style],
    },
    h(Text, { style: [{ color: "#fff" }, textStyle] }, children ?? labels.signIn),
  );
}

/** The signed-in person; pressing it shows their account page and the way out. */
export function UserButton({ style, textStyle }: Looks) {
  const { session, labels } = useSuperSSO();
  const { user } = useUser();
  const [open, setOpen] = useState(false);
  if (!user) return null;
  const looks = { textStyle };
  return h(
    View,
    { style },
    item(user.name ?? user.email ?? user.id, () => setOpen(!open), looks, { accessibilityState: { expanded: open } }),
    open ? item(labels.account, () => Linking.openURL(session.accountHref), looks) : null,
    open ? item(labels.signOut, () => session.signOut(), looks) : null,
  );
}

/** Lists the person's organizations; picking one signs in for it. */
export function OrganizationSwitcher({ style, textStyle }: Looks) {
  const { session, labels } = useSuperSSO();
  const { user } = useUser();
  const { organization } = useOrganization();
  const list = useOrganizations();
  const [open, setOpen] = useState(false);
  if (!user) return null;
  const current = list.find((o) => o.id === organization?.id);
  const looks = { textStyle };
  return h(
    View,
    { style },
    item(current?.name ?? labels.chooseOrganization, () => setOpen(!open), looks, { accessibilityState: { expanded: open } }),
    open
      ? h(
          View,
          null,
          ...list.map((o) =>
            h(
              View,
              { key: o.id },
              item(o.id === organization?.id ? `✓ ${o.name}` : o.name, () => session.signIn({ organization: o.id }), looks),
            ),
          ),
          item(labels.manageOrganizations, () => Linking.openURL(session.manageOrganizationsHref), looks),
        )
      : null,
  );
}
