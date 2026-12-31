# @supersolutions/super-sso-svelte

Super SSO for Svelte 5 (5.29 or newer).

```svelte
<script lang="ts">
  import { OrganizationSwitcher, setSuperSSO, SignedIn, SignedOut, SignIn, UserButton } from "@supersolutions/super-sso-svelte";
  import "@supersolutions/super-sso-svelte/styles.css";

  const sso = setSuperSSO({ issuer, clientId });
</script>

<SignedOut><SignIn locale="en" /></SignedOut>
<SignedIn>
  {#snippet children(user)}
    {user.email}
    <OrganizationSwitcher />
    <UserButton />
  {/snippet}
</SignedIn>
```

`sso` is a store (`$sso.user`, `$sso.organization`), and `getSuperSSO()` reads it
from any child component. With a server, pass `session: createRouteSession()` to use the routes of `@supersolutions/super-sso-server` instead.
