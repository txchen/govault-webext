<script setup lang="ts">
const props = defineProps<{
  modelValue: boolean;
}>();

const emit = defineEmits<{
  "update:modelValue": [value: boolean];
}>();
</script>

<template>
  <button
    type="button"
    role="switch"
    :aria-checked="props.modelValue"
    :data-state="props.modelValue ? 'checked' : 'unchecked'"
    class="relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition-colors"
    :class="props.modelValue ? 'bg-[var(--gv-accent)]' : 'bg-[var(--gv-fill-strong)]'"
    @click="emit('update:modelValue', !props.modelValue)"
  >
    <span
      class="block h-4 w-4 rounded-full bg-white shadow-xs transition-transform"
      :class="props.modelValue ? 'translate-x-[18px]' : 'translate-x-0.5'"
    />
  </button>
</template>
