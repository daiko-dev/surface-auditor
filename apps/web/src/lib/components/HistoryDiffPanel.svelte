<script lang="ts">
	import { onMount } from 'svelte';
	import { fetchHistory, fetchHistoryDiff, fetchScanById } from '#lib/api.ts';
	import type { HistorySummary, RiskLevel, ScanDiffResult, ScanReport } from '#lib/types.ts';

	interface Props {
		onLoadReport: (report: ScanReport) => void;
		refreshTrigger?: number;
	}

	let { onLoadReport, refreshTrigger = 0 }: Props = $props();

	let history = $state<HistorySummary[]>([]);
	let isLoadingHistory = $state(true);
	let historyError = $state<string | null>(null);
	let loadingScanId = $state<number | null>(null);
	let actionError = $state<string | null>(null);

	let selectedDomain = $state('');
	let fromId = $state<number | null>(null);
	let toId = $state<number | null>(null);
	let isComparing = $state(false);
	let diffError = $state<string | null>(null);
	let diffResult = $state<ScanDiffResult | null>(null);

	const RISK_LABELS: Record<RiskLevel, string> = {
		low: 'Bajo',
		medium: 'Medio',
		high: 'Alto',
		critical: 'Crítico'
	};

	let comparableDomains = $derived.by(() => {
		const counts = new Map<string, number>();
		for (const item of history) {
			counts.set(item.domain, (counts.get(item.domain) ?? 0) + 1);
		}
		return Array.from(counts.entries())
			.filter(([, count]) => count >= 2)
			.map(([domain]) => domain);
	});

	let domainScans = $derived(
		selectedDomain ? history.filter((item) => item.domain === selectedDomain) : []
	);

	function formatTimestamp(iso: string): string {
		const date = new Date(iso);
		if (Number.isNaN(date.getTime())) return iso;
		return date.toLocaleString('es-ES', {
			dateStyle: 'short',
			timeStyle: 'short'
		});
	}

	function syncDiffDefaults(items: HistorySummary[]) {
		const counts = new Map<string, number>();
		for (const item of items) {
			counts.set(item.domain, (counts.get(item.domain) ?? 0) + 1);
		}
		const available = Array.from(counts.entries())
			.filter(([, count]) => count >= 2)
			.map(([domain]) => domain);

		if (available.length === 0) {
			selectedDomain = '';
			fromId = null;
			toId = null;
			return;
		}

		if (!available.includes(selectedDomain)) {
			selectedDomain = available[0];
		}

		const matching = items.filter((item) => item.domain === selectedDomain);
		if (matching.length >= 2) {
			const hasFrom = matching.some((item) => item.id === fromId);
			const hasTo = matching.some((item) => item.id === toId);
			if (!hasFrom || !hasTo || fromId === toId) {
				fromId = matching[1].id;
				toId = matching[0].id;
			}
		}
	}

	async function loadHistory() {
		isLoadingHistory = true;
		historyError = null;
		try {
			const items = await fetchHistory(20);
			history = items;
			syncDiffDefaults(items);
		} catch {
			historyError = 'Historial no disponible temporalmente en este entorno.';
		} finally {
			isLoadingHistory = false;
		}
	}

	onMount(() => {
		void loadHistory();
	});

	$effect(() => {
		if (refreshTrigger > 0) {
			void loadHistory();
		}
	});

	function handleDomainChange(event: Event) {
		const target = event.currentTarget as HTMLSelectElement;
		selectedDomain = target.value;
		diffResult = null;
		diffError = null;
		const matching = history.filter((item) => item.domain === selectedDomain);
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

	async function handleSelectHistoryItem(id: number) {
		if (loadingScanId !== null) return;
		loadingScanId = id;
		actionError = null;

		try {
			const loaded = await fetchScanById(id);
			onLoadReport(loaded);
		} catch {
			actionError = 'No se pudo cargar la auditoría seleccionada del historial.';
		} finally {
			loadingScanId = null;
		}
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
	aria-label="Historial reciente y comparación"
	class="rounded border border-border-subtle/60 bg-obsidian-900 p-4 sm:p-5"
>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h2 class="text-base font-semibold text-ink-primary">Historial reciente</h2>
		<span class="font-mono text-xs text-ink-muted">
			{history.length} {history.length === 1 ? 'registro' : 'registros'}
		</span>
	</div>

	{#if isLoadingHistory && history.length === 0}
		<p class="mt-3 text-sm text-ink-muted" role="status">
			Consultando historial de auditorías...
		</p>
	{:else if historyError}
		<p class="mt-3 rounded border border-border-subtle/60 bg-obsidian-800 px-3 py-2 text-sm text-ink-secondary">
			{historyError}
		</p>
	{:else if history.length === 0}
		<p class="mt-3 rounded border border-border-subtle/60 bg-obsidian-800 px-3 py-2.5 text-sm text-ink-secondary">
			Sin escaneos registrados todavía en el historial.
		</p>
	{:else}
		{#if actionError}
			<p
				role="alert"
				class="mt-3 rounded border border-status-danger/70 bg-obsidian-950 px-3 py-2 text-sm text-status-danger"
			>
				{actionError}
			</p>
		{/if}

		<ul class="mt-3 grid grid-cols-1 gap-2 md:grid-cols-2 lg:grid-cols-3">
			{#each history as item (item.id)}
				<li class="min-w-0">
					<button
						type="button"
						onclick={() => handleSelectHistoryItem(item.id)}
						disabled={loadingScanId === item.id}
						aria-disabled={loadingScanId === item.id}
						class="flex min-h-[44px] min-w-[44px] w-full flex-col items-start justify-center gap-1 rounded border border-border-subtle bg-obsidian-800 px-3.5 py-2.5 text-left transition-colors hover:border-amber-400 disabled:opacity-60"
					>
						<span class="w-full break-all font-mono text-sm font-medium text-ink-primary">
							{item.domain}
						</span>
						<span class="flex w-full flex-wrap items-center justify-between gap-2 text-xs text-ink-muted">
							<span>{formatTimestamp(item.scannedAt)}</span>
							<span class="font-mono text-ink-secondary">
								{item.riskScore}/100 ({RISK_LABELS[item.riskLevel] ?? item.riskLevel})
							</span>
						</span>
					</button>
				</li>
			{/each}
		</ul>

		<div class="mt-5 border-t border-border-subtle/50 pt-4">
			<h3 class="text-sm font-semibold text-ink-primary">Comparar evolución de subdominios</h3>

			{#if comparableDomains.length === 0}
				<p class="mt-2 text-xs text-ink-muted">
					Se necesitan al menos dos escaneos del mismo dominio para comparar diferencias entre fechas.
				</p>
			{:else}
				<div class="mt-3 grid grid-cols-1 gap-3 md:grid-cols-3 lg:grid-cols-[1fr_1fr_1fr_auto] lg:items-end">
					<div class="min-w-0">
						<label
							for="diff-domain"
							class="mb-1 block text-xs font-medium text-ink-secondary"
						>
							Dominio
						</label>
						<select
							id="diff-domain"
							value={selectedDomain}
							onchange={handleDomainChange}
							class="min-h-[44px] w-full rounded border border-border-subtle bg-obsidian-800 px-3 py-2 font-mono text-xs text-ink-primary focus:border-amber-400 focus:outline-none"
						>
							{#each comparableDomains as domain (domain)}
								<option value={domain}>{domain}</option>
							{/each}
						</select>
					</div>

					<div class="min-w-0">
						<label
							for="diff-from"
							class="mb-1 block text-xs font-medium text-ink-secondary"
						>
							Fecha inicial (origen)
						</label>
						<select
							id="diff-from"
							value={fromId ?? ''}
							onchange={handleFromChange}
							class="min-h-[44px] w-full rounded border border-border-subtle bg-obsidian-800 px-3 py-2 font-mono text-xs text-ink-primary focus:border-amber-400 focus:outline-none"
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
							class="mb-1 block text-xs font-medium text-ink-secondary"
						>
							Fecha posterior (destino)
						</label>
						<select
							id="diff-to"
							value={toId ?? ''}
							onchange={handleToChange}
							class="min-h-[44px] w-full rounded border border-border-subtle bg-obsidian-800 px-3 py-2 font-mono text-xs text-ink-primary focus:border-amber-400 focus:outline-none"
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
						class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded border border-border-subtle bg-obsidian-800 px-4 py-2 text-sm font-medium text-ink-primary transition-colors hover:border-amber-400 hover:text-amber-400 disabled:opacity-60"
					>
						{isComparing ? 'Comparando...' : 'Comparar diferencias'}
					</button>
				</div>

				{#if diffError}
					<p
						role="alert"
						class="mt-3 rounded border border-status-danger/70 bg-obsidian-950 px-3 py-2 text-sm text-status-danger"
					>
						{diffError}
					</p>
				{/if}

				{#if diffResult}
					<div class="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
						<div class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-3.5">
							<h4 class="text-xs font-semibold uppercase tracking-wider text-status-ok">
								Subdominios añadidos ({diffResult.added.length})
							</h4>
							{#if diffResult.added.length === 0}
								<p class="mt-2 text-xs text-ink-muted">Sin subdominios nuevos entre ambas fechas.</p>
							{:else}
								<ul class="mt-2 space-y-1">
									{#each diffResult.added as sub (sub)}
										<li class="break-all font-mono text-xs text-ink-primary">+ {sub}</li>
									{/each}
								</ul>
							{/if}
						</div>

						<div class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-3.5">
							<h4 class="text-xs font-semibold uppercase tracking-wider text-status-danger">
								Subdominios eliminados ({diffResult.removed.length})
							</h4>
							{#if diffResult.removed.length === 0}
								<p class="mt-2 text-xs text-ink-muted">Sin subdominios eliminados entre ambas fechas.</p>
							{:else}
								<ul class="mt-2 space-y-1">
									{#each diffResult.removed as sub (sub)}
										<li class="break-all font-mono text-xs text-ink-primary">- {sub}</li>
									{/each}
								</ul>
							{/if}
						</div>
					</div>
				{/if}
			{/if}
		</div>
	{/if}
</section>
