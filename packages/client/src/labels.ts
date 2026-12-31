// Every word the components show. Pass your own to change one or add a language.
export interface Labels {
  signIn: string;
  signOut: string;
  account: string;
  chooseOrganization: string;
  manageOrganizations: string;
}

export const labelSets: Record<string, Labels> = {
  en: {
    signIn: "Sign in",
    signOut: "Sign out",
    account: "Account",
    chooseOrganization: "Choose organization",
    manageOrganizations: "Manage organizations",
  },
  "zh-TW": {
    signIn: "登入",
    signOut: "登出",
    account: "帳號",
    chooseOrganization: "選擇組織",
    manageOrganizations: "管理組織",
  },
};

export function labelsFor(locale = "en", own: Partial<Labels> = {}): Labels {
  const base = labelSets[locale] ?? labelSets[locale.split("-")[0] ?? "en"] ?? labelSets.en!;
  return { ...base, ...own };
}
