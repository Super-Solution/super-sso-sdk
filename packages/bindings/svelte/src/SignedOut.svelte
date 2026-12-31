<script>
  import { getSuperSSO } from "./index.js";
  let { children } = $props();
  const sso = getSuperSSO();
</script>

{#if !$sso.loading && !$sso.user}{@render children?.()}{/if}
