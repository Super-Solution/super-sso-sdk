# @supersolutions/super-sso-vue

Super SSO for Vue 3.

```ts
import { createSuperSSO } from "@supersolutions/super-sso-vue";
import "@supersolutions/super-sso-vue/styles.css";

createApp(App).use(createSuperSSO({ issuer, clientId })).mount("#app");
```

```vue
<script setup lang="ts">
import { OrganizationSwitcher, SignedIn, SignedOut, SignIn, UserButton, useSuperSSO } from "@supersolutions/super-sso-vue";
const { state, getAccessToken } = useSuperSSO();
</script>

<template>
  <SignedOut><SignIn locale="en" /></SignedOut>
  <SignedIn v-slot="{ user }">
    {{ user.email }}
    <OrganizationSwitcher />
    <UserButton />
  </SignedIn>
</template>
```

With a server, pass `session: createRouteSession()` to use the routes of `@supersolutions/super-sso-server` instead.
