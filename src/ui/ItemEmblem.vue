<script setup lang="ts">
import { computed } from "vue";
import { CreditCard, IdCard, KeyRound, StickyNote } from "lucide-vue-next";

const props = withDefaults(
  defineProps<{
    name: string;
    type?: number;
    size?: number;
  }>(),
  { type: 1, size: 28 },
);

const PALETTES: ReadonlyArray<[string, string]> = [
  ["#4f8bff", "#1f5fd6"],
  ["#7a7cff", "#4b44d6"],
  ["#a77bff", "#7440dd"],
  ["#f26daa", "#c93a7c"],
  ["#ff7a6b", "#d9433a"],
  ["#ffa24d", "#e0711b"],
  ["#35c98a", "#16955c"],
  ["#2cc4c4", "#128b9a"],
  ["#6b8aa8", "#3f5873"],
];

const gradient = computed(() => {
  if (props.type === 3) return "linear-gradient(180deg, #35c98a, #16955c)";
  if (props.type === 4) return "linear-gradient(180deg, #a77bff, #7440dd)";
  if (props.type === 2) return "linear-gradient(180deg, #ffc145, #e69400)";
  if (props.type === 5) return "linear-gradient(180deg, #7d8a9c, #4a5568)";

  let hash = 2166136261;
  const lower = props.name.toLowerCase();
  for (let i = 0; i < lower.length; i++) {
    hash ^= lower.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  const [top, bottom] = PALETTES[(hash >>> 0) % PALETTES.length]!;
  return `linear-gradient(180deg, ${top}, ${bottom})`;
});

const monogram = computed(() => {
  const match = props.name.match(/[A-Za-z0-9]/);
  return match ? match[0].toUpperCase() : "•";
});
</script>

<template>
  <span
    class="inline-flex shrink-0 items-center justify-center font-semibold text-white select-none"
    :style="{
      width: size + 'px',
      height: size + 'px',
      borderRadius: Math.round(size * 0.26) + 'px',
      fontSize: Math.round(size * 0.45) + 'px',
      background: gradient,
      boxShadow: 'inset 0 0 0 0.5px rgba(0, 0, 0, 0.1)',
    }"
    aria-hidden="true"
  >
    <CreditCard v-if="type === 3" :size="Math.round(size * 0.52)" />
    <IdCard v-else-if="type === 4" :size="Math.round(size * 0.52)" />
    <StickyNote v-else-if="type === 2" :size="Math.round(size * 0.52)" />
    <KeyRound v-else-if="type === 5" :size="Math.round(size * 0.52)" />
    <span v-else>{{ monogram }}</span>
  </span>
</template>
