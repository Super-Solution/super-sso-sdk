<script>
  import { getSuperSSO } from "./index.js";
  let { children } = $props();
  const sso = getSuperSSO();
</script>

{#if $sso.user}{@render children?.($sso.user)}{/if}
