<script setup lang="ts">
withDefaults(
  defineProps<{
    size?: number;
  }>(),
  { size: 24 },
);
</script>

<template>
  <span
    class="inline-flex shrink-0 items-center justify-center text-white"
    :style="{
      width: size + 'px',
      height: size + 'px',
      borderRadius: Math.round(size * 0.28) + 'px',
      background: 'linear-gradient(160deg, #3f7dff, #1748b8)',
      boxShadow: '0 2px 6px -2px rgba(23, 72, 184, 0.5), inset 0 0 0 0.5px rgba(255, 255, 255, 0.14)',
    }"
    aria-hidden="true"
  >
    <svg
      :width="Math.round(size * 0.58)"
      :height="Math.round(size * 0.58)"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
    >
      <path
        d="M12 2.6 4.6 5.4v5.8c0 4.7 3.1 8.6 7.4 10.2 4.3-1.6 7.4-5.5 7.4-10.2V5.4z"
        fill="currentColor"
        fill-opacity="0.2"
      />
      <circle cx="12" cy="10.6" r="2.2" />
      <path d="M12 12.8v3.5" />
    </svg>
  </span>
</template>
