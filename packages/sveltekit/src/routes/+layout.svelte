<script lang="ts">
  import type { Snippet } from 'svelte';
  let { children }: { children: Snippet } = $props();
</script>
<svelte:head>
  <title>Crossauth Svelte Package</title>
</svelte:head>

{@render children()}
