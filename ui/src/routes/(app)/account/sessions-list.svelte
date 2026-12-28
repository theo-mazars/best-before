<script lang="ts">
	import { toast } from 'svelte-sonner';
	import MonitorSmartphoneIcon from '@lucide/svelte/icons/monitor-smartphone';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import TimeAgo from '#lib/components/time-ago.svelte';
	import { api, ApiError, type ActiveSession } from '#lib/api.js';

	let { sessions, ondone }: { sessions: ActiveSession[]; ondone: () => Promise<unknown> } =
		$props();

	const others = $derived(sessions.filter((s) => !s.current).length);
	let ending = $state(false);

	async function endOthers() {
		if (ending) return;
		ending = true;
		try {
			await api('DELETE', '/sessions/others');
			toast.success('Other sessions logged out');
			await ondone();
		} catch (err) {
			toast.error(err instanceof ApiError ? err.message : 'Something went wrong.');
		} finally {
			ending = false;
		}
	}
</script>

<section class="rounded-md border text-sm" aria-label="Sessions">
	<div class="flex flex-wrap items-center gap-2 border-b px-3 py-2">
		<MonitorSmartphoneIcon class="size-4 text-muted-foreground" />
		<h2 class="font-medium">Sessions</h2>
		<span class="text-xs text-muted-foreground tabular-nums">{sessions.length}</span>
		<Button
			variant="destructive"
			size="sm"
			class="ml-auto h-7"
			disabled={!others || ending}
			onclick={endOthers}
		>
			Log out other sessions
		</Button>
	</div>
	<ul class="divide-y">
		{#each sessions as s (s.id)}
			<li class="flex flex-col gap-0.5 px-3 py-2">
				<div class="flex flex-wrap items-center gap-x-2 gap-y-1">
					<span class="font-medium">{s.browser}</span>
					<span class="text-muted-foreground tabular-nums">{s.ip}</span>
					{#if s.current}
						<Badge variant="secondary">This session</Badge>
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
</section>
