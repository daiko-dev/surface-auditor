<script lang="ts">
	import { untrack } from 'svelte';
	import autoAnimate from '@formkit/auto-animate';
	import GitCompare from 'lucide-svelte/icons/git-compare';
	import { fetchHistoryDiff } from '#lib/api.ts';
	import type { HistorySummary, ScanDiffResult } from '#lib/types.ts';

	interface Props {
		history: HistorySummary[];
		isLoadingHistory?: boolean;
		historyError?: string | null;
	}

	let { history, isLoadingHistory = false, historyError = null }: Props = $props();

	let selectedDomain = $state('');
	let fromId = $state<number | null>(null);
	let toId = $state<number | null>(null);
	let isComparing = $state(false);
	let diffError = $state<string | null>(null);
	let diffResult = $state<ScanDiffResult | null>(null);

	let comparableDomains = $derived.by(() => {
		const counts = new Map<string, number>();
		for (const item of history ?? []) {
			counts.set(item.domain, (counts.get(item.domain) ?? 0) + 1);
		}
		return Array.from(counts.entries())
			.filter(([, count]) => count >= 2)
			.map(([domain]) => domain);
	});

	let domainScans = $derived(
		selectedDomain ? (history ?? []).filter((item) => item.domain === selectedDomain) : []
	);

	function formatTimestamp(iso: string): string {
		const date = new Date(iso);
		if (Number.isNaN(date.getTime())) return iso;
		return date.toLocaleString('es-ES', {
			dateStyle: 'short',
			timeStyle: 'short'
		});
	}

	$effect(() => {
		const items = history ?? [];
		const available = comparableDomains;

		if (available.length === 0) {
			selectedDomain = '';
			fromId = null;
			toId = null;
			diffResult = null;
			return;
		}

		const currentDomain = untrack(() => selectedDomain);
		const nextDomain = available.includes(currentDomain) ? currentDomain : available[0];
		if (nextDomain !== currentDomain) {
			selectedDomain = nextDomain;
			diffResult = null;
			diffError = null;
		}

		const matching = items.filter((item) => item.domain === nextDomain);
		if (matching.length >= 2) {
			const curFrom = untrack(() => fromId);
			const curTo = untrack(() => toId);
			const hasFrom = matching.some((item) => item.id === curFrom);
			const hasTo = matching.some((item) => item.id === curTo);
			if (!hasFrom || !hasTo || curFrom === curTo) {
				fromId = matching[1].id;
				toId = matching[0].id;
			}
		}
	});

	function handleDomainChange(event: Event) {
		const target = event.currentTarget as HTMLSelectElement;
		selectedDomain = target.value;
		diffResult = null;
		diffError = null;
		const matching = (history ?? []).filter((item) => item.domain === selectedDomain);
		if (matching.length >= 2) {
			fromId = matching[1].id;
			toId = matching[0].id;
		} else {
			fromId = null;
			toId = null;
		}
	}

	function handleFromChange(event: Event) {
		const value = Number.parseInt((event.currentTarget as HTMLSelectElement).value, 10);
		fromId = Number.isFinite(value) ? value : null;
		diffError = null;
	}

	function handleToChange(event: Event) {
		const value = Number.parseInt((event.currentTarget as HTMLSelectElement).value, 10);
		toId = Number.isFinite(value) ? value : null;
		diffError = null;
	}

	async function handleCompareDiff() {
		if (isComparing) return;
		if (fromId === null || toId === null) {
			diffError = 'Selecciona dos auditorías del mismo dominio para comparar.';
			return;
		}
		if (fromId === toId) {
			diffError = 'Selecciona dos fechas distintas para calcular diferencias.';
			return;
		}

		isComparing = true;
		diffError = null;
		try {
			diffResult = await fetchHistoryDiff(fromId, toId);
		} catch {
			diffError = 'No se pudo calcular la comparación entre las fechas seleccionadas.';
		} finally {
			isComparing = false;
		}
	}
</script>

<section
	id="history-section"
	aria-label="Comparador de evolución de subdominios"
	class="rounded-lg border border-white/[0.08] bg-obsidian-900 p-5"
>
	<div class="flex items-center gap-2">
		<GitCompare class="h-4 w-4 shrink-0 text-ink-muted" aria-hidden="true" />
		<h2 class="text-sm font-medium text-ink-primary">Comparar evolución de subdominios</h2>
	</div>

	{#if isLoadingHistory && (history ?? []).length === 0}
		<p class="mt-3 text-xs text-ink-muted" role="status">
			Consultando historial de auditorías...
		</p>
	{:else if historyError && (history ?? []).length === 0}
		<p class="mt-3 text-xs text-ink-secondary">
			{historyError}
		</p>
	{:else if comparableDomains.length === 0}
		<p class="mt-3 text-xs text-ink-muted">
			Se necesitan al menos dos escaneos del mismo dominio para comparar diferencias.
		</p>
	{:else}
		<div class="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3 lg:grid-cols-[1fr_1fr_1fr_auto] lg:items-end">
			<div class="min-w-0">
				<label
					for="diff-domain"
					class="mb-1.5 block text-xs font-medium text-ink-secondary"
				>
					Dominio
				</label>
				<select
					id="diff-domain"
					value={selectedDomain}
					onchange={handleDomainChange}
					class="min-h-[44px] w-full rounded-lg border border-white/35 bg-obsidian-950 px-3 py-2 font-mono text-xs text-ink-primary focus:border-[#E5E5E6] focus:outline-none"
				>
					{#each comparableDomains as domain (domain)}
						<option value={domain}>{domain}</option>
					{/each}
				</select>
			</div>

			<div class="min-w-0">
				<label
					for="diff-from"
					class="mb-1.5 block text-xs font-medium text-ink-secondary"
				>
					Fecha inicial (origen)
				</label>
				<select
					id="diff-from"
					value={fromId ?? ''}
					onchange={handleFromChange}
					class="min-h-[44px] w-full rounded-lg border border-white/35 bg-obsidian-950 px-3 py-2 font-mono text-xs text-ink-primary focus:border-[#E5E5E6] focus:outline-none"
				>
					{#each domainScans as scan (scan.id)}
						<option value={scan.id}>
							{formatTimestamp(scan.scannedAt)} ({scan.subdomainCount} sub.)
						</option>
					{/each}
				</select>
			</div>

			<div class="min-w-0">
				<label
					for="diff-to"
					class="mb-1.5 block text-xs font-medium text-ink-secondary"
				>
					Fecha posterior (destino)
				</label>
				<select
					id="diff-to"
					value={toId ?? ''}
					onchange={handleToChange}
					class="min-h-[44px] w-full rounded-lg border border-white/35 bg-obsidian-950 px-3 py-2 font-mono text-xs text-ink-primary focus:border-[#E5E5E6] focus:outline-none"
				>
					{#each domainScans as scan (scan.id)}
						<option value={scan.id}>
							{formatTimestamp(scan.scannedAt)} ({scan.subdomainCount} sub.)
						</option>
					{/each}
				</select>
			</div>

			<button
				type="button"
				onclick={handleCompareDiff}
				disabled={isComparing}
				aria-disabled={isComparing}
				class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center gap-2 rounded-lg border border-white/35 bg-transparent px-4 py-2 text-sm font-medium text-ink-primary transition-colors hover:border-white/60 hover:bg-white/[0.04] disabled:opacity-60"
			>
				<GitCompare class="h-4 w-4 shrink-0" aria-hidden="true" />
				<span>{isComparing ? 'Comparando...' : 'Comparar diferencias'}</span>
			</button>
		</div>

		{#if diffError}
			<p
				role="alert"
				class="mt-3 rounded-lg border border-rose-400/50 bg-obsidian-950 px-3 py-2 text-sm text-rose-300"
			>
				{diffError}
			</p>
		{/if}

		{#if diffResult}
			<div
				use:autoAnimate
				class="mt-4 grid grid-cols-1 divide-y divide-white/[0.08] rounded-lg border border-white/[0.08] bg-obsidian-950 md:grid-cols-2 md:divide-x md:divide-y-0"
			>
				<div class="min-w-0 p-4">
					<h3 class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-emerald-300">
						<span aria-hidden="true">+</span>
						<span>Subdominios añadidos ({diffResult.added.length})</span>
					</h3>
					{#if diffResult.added.length === 0}
						<p class="mt-2.5 text-xs text-ink-muted">Sin subdominios nuevos entre ambas fechas.</p>
					{:else}
						<ul use:autoAnimate class="mt-3 divide-y divide-white/[0.06]">
							{#each diffResult.added as sub (sub)}
								<li class="flex items-center gap-2 py-1.5 font-mono text-xs text-ink-primary">
									<span class="shrink-0 font-semibold text-emerald-400" aria-hidden="true">+</span>
									<span class="break-all">{sub}</span>
								</li>
							{/each}
						</ul>
					{/if}
				</div>

				<div class="min-w-0 p-4">
					<h3 class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-rose-300">
						<span aria-hidden="true">-</span>
						<span>Subdominios eliminados ({diffResult.removed.length})</span>
					</h3>
					{#if diffResult.removed.length === 0}
						<p class="mt-2.5 text-xs text-ink-muted">Sin subdominios eliminados entre ambas fechas.</p>
					{:else}
						<ul use:autoAnimate class="mt-3 divide-y divide-white/[0.06]">
							{#each diffResult.removed as sub (sub)}
								<li class="flex items-center gap-2 py-1.5 font-mono text-xs text-ink-primary">
									<span class="shrink-0 font-semibold text-rose-400" aria-hidden="true">-</span>
									<span class="break-all">{sub}</span>
								</li>
							{/each}
						</ul>
					{/if}
				</div>
			</div>
		{/if}
	{/if}
</section>
