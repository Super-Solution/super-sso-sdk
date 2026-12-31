<script setup lang="ts">
import { OrganizationSwitcher, SignedIn, SignedOut, SignIn, UserButton } from "@supersolutions/super-sso-vue";
</script>

<template>
  <SignedOut>
    <SignIn />
  </SignedOut>
  <SignedIn v-slot="{ user }">
    <p id="who">{{ user.email }}</p>
    <OrganizationSwitcher />
    <UserButton />
  </SignedIn>
</template>
