<script setup lang="ts">
import { Shield } from "lucide-vue-next";
import { Separator } from "reka-ui";
</script>

<template>
  <main class="w-80 bg-white p-4 text-slate-900">
    <header class="flex items-center gap-2">
      <Shield class="h-5 w-5 text-slate-800" aria-hidden="true" />
      <h1 class="text-base font-semibold tracking-tight">GoVault</h1>
    </header>
    <Separator class="my-3 h-px w-full bg-slate-200" />
    <p class="text-sm text-slate-600">Sign in to unlock your vault.</p>
  </main>
</template>
