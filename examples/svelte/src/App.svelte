<script lang="ts">
  import { OrganizationSwitcher, setSuperSSO, SignedIn, SignedOut, SignIn, UserButton } from "@supersolutions/super-sso-svelte";
  import { config } from "./config";

  setSuperSSO(config);
</script>

<SignedOut>
  <SignIn />
</SignedOut>
<SignedIn>
  {#snippet children(user)}
    <p id="who">{user.email}</p>
    <OrganizationSwitcher />
    <UserButton />
  {/snippet}
</SignedIn>
