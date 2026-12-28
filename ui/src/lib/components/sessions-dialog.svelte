<script lang="ts">
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { toast } from 'svelte-sonner';
	import LoaderIcon from '@lucide/svelte/icons/loader-circle';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Dialog from '#lib/components/ui/dialog/index.js';
	import TimeAgo from '#lib/components/time-ago.svelte';
	import { api, ApiError, type ActiveSession } from '#lib/api.js';

	let { onclose }: { onclose: () => void } = $props();

	let sessions = $state<ActiveSession[]>([]);
	let loading = $state(true);
	let ending = $state(false);
	const others = $derived(sessions.filter((s) => !s.current).length);

	function fail(err: unknown) {
		if (err instanceof ApiError && err.status === 401) return goto(resolve('/(auth)/login'));
		toast.error(err instanceof ApiError ? err.message : 'Something went wrong.');
	}

	onMount(async () => {
		try {
			sessions = await api<ActiveSession[]>('GET', '/sessions');
			loading = false;
		} catch (err) {
			fail(err);
			onclose();
		}
	});

	async function endOthers() {
		if (ending) return;
		ending = true;
		try {
			await api('DELETE', '/sessions/others');
			sessions = sessions.filter((s) => s.current);
			toast.success('Other sessions logged out');
		} catch (err) {
			fail(err);
		} finally {
			ending = false;
		}
	}
</script>

<Dialog.Root open onOpenChange={(open) => !open && onclose()}>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header>
			<Dialog.Title>Sessions</Dialog.Title>
		</Dialog.Header>
		{#if loading}
			<div class="flex justify-center py-4 text-muted-foreground" role="status">
				<LoaderIcon class="size-5 animate-spin" />
				<span class="sr-only">Loading</span>
			</div>
		{:else}
			<ul class="max-h-80 divide-y overflow-y-auto rounded-md border text-sm">
				{#each sessions as s (s.id)}
					<li class="flex flex-col gap-0.5 px-3 py-2">
						<div class="flex flex-wrap items-center gap-x-2 gap-y-1">
							<span class="font-medium">{s.browser}</span>
							<span class="text-muted-foreground tabular-nums">{s.ip}</span>
							{#if s.current}
								<Badge variant="secondary" class="ml-auto">This session</Badge>
							{/if}
						</div>
						<div class="flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
							<span>Active</span>
							<TimeAgo time={s.lastSeenAt} />
							<span>· logged in</span>
							<TimeAgo time={s.createdAt} />
							<span>· expires</span>
							<TimeAgo time={s.expiresAt} />
						</div>
					</li>
				{/each}
			</ul>
			<Dialog.Footer>
				<Button variant="destructive" disabled={!others || ending} onclick={endOthers}>
					Log out other sessions
				</Button>
			</Dialog.Footer>
		{/if}
	</Dialog.Content>
</Dialog.Root>
