<script>
  import { mountOrganizationSwitcher } from "@supersolutions/super-sso-web";
  import { getSuperSSO } from "./index.js";
  let props = $props();
  const { session } = getSuperSSO();

  // Draws again when a prop changes, and takes itself off with the component.
  const draw = (host) => mountOrganizationSwitcher(host, session, { ...props });
</script>

<span {@attach draw}></span>
