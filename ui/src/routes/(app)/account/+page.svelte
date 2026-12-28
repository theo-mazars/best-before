<script lang="ts">
	import { invalidate } from '$app/navigation';
	import PageHeader from '#lib/components/page-header.svelte';
	import SessionsList from './sessions-list.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	const refresh = () => invalidate('app:account');
</script>

<PageHeader title="Account" {refresh} />

<div class="flex max-w-3xl flex-col gap-4 p-4">
	<SessionsList sessions={data.sessions} ondone={refresh} />
</div>
