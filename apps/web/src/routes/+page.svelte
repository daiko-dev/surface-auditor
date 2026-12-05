<script lang="ts">
	import { ApiClientError, runScan } from '#lib/api.ts';
	import AiReportTab from '#lib/components/AiReportTab.svelte';
	import ControlBar from '#lib/components/ControlBar.svelte';
	import DnsMailTab from '#lib/components/DnsMailTab.svelte';
	import HistoryDiffPanel from '#lib/components/HistoryDiffPanel.svelte';
	import HttpHeadersTab from '#lib/components/HttpHeadersTab.svelte';
	import KpiStrip from '#lib/components/KpiStrip.svelte';
	import SubdomainsTab from '#lib/components/SubdomainsTab.svelte';
	import { DEMO_REPORT } from '#lib/demo.ts';
	import type { ScanReport } from '#lib/types.ts';

	type ConsoleStatus = 'idle' | 'loading' | 'success' | 'error';
	type TabId = 'subdomains' | 'dns' | 'http' | 'ai';

	const TABS: Array<{ id: TabId; label: string; tabId: string; panelId: string }> = [
		{ id: 'subdomains', label: 'Subdominios', tabId: 'tab-subdomains', panelId: 'panel-subdomains' },
		{ id: 'dns', label: 'DNS y Correo', tabId: 'tab-dns', panelId: 'panel-dns' },
		{ id: 'http', label: 'Cabeceras HTTP', tabId: 'tab-http', panelId: 'panel-http' },
		{ id: 'ai', label: 'Reporte IA y Exportación', tabId: 'tab-ai', panelId: 'panel-ai' }
	];

	let status = $state<ConsoleStatus>('idle');
	let report = $state.raw<ScanReport | null>(null);
	let activeTab = $state<TabId>('subdomains');
	let aiMarkdown = $state<string | null>(null);
	let errorMessage = $state<string | null>(null);
	let domainInput = $state('');
	let activeTarget = $state('');
	let historyRefresh = $state(0);
	let isDemoMode = $state(false);
	let tabRefs = $state<Record<TabId, HTMLButtonElement | undefined>>({
		subdomains: undefined,
		dns: undefined,
		http: undefined,
		ai: undefined
	});

	let scanRequestSeq = 0;

	function formatScanError(err: unknown): string {
		if (err instanceof ApiClientError) {
			if (err.status === 429 && err.retryAfter) {
				return `Límite de peticiones alcanzado. Espera ${err.retryAfter} segundos antes de reintentar.`;
			}
			return err.message;
		}
		return 'Error inesperado al ejecutar la auditoría de superficie.';
	}

	async function handleScan(domain: string) {
		const currentSeq = ++scanRequestSeq;
		activeTarget = domain;
		status = 'loading';
		errorMessage = null;
		aiMarkdown = null;
		isDemoMode = false;

		try {
			const result = await runScan(domain);
			if (currentSeq !== scanRequestSeq) return;
			report = result;
			domainInput = result.domain;
			status = 'success';
			activeTab = 'subdomains';
			historyRefresh += 1;
		} catch (err) {
			if (currentSeq !== scanRequestSeq) return;
			errorMessage = formatScanError(err);
			status = 'error';
		}
	}

	function handleLoadDemo() {
		scanRequestSeq += 1;
		report = DEMO_REPORT;
		domainInput = DEMO_REPORT.domain;
		activeTarget = DEMO_REPORT.domain;
		aiMarkdown = null;
		errorMessage = null;
		isDemoMode = true;
		status = 'success';
		activeTab = 'subdomains';
	}

	function handleLoadFromHistory(loaded: ScanReport) {
		scanRequestSeq += 1;
		report = loaded;
		domainInput = loaded.domain;
		activeTarget = loaded.domain;
		aiMarkdown = null;
		errorMessage = null;
		isDemoMode = false;
		status = 'success';
		activeTab = 'subdomains';
	}

	function handleAiGenerated(markdown: string) {
		aiMarkdown = markdown;
	}

	function selectTab(id: TabId) {
		activeTab = id;
	}

	function handleTabKeydown(event: KeyboardEvent, index: number) {
		let nextIndex: number | null = null;

		if (event.key === 'ArrowRight') {
			nextIndex = (index + 1) % TABS.length;
		} else if (event.key === 'ArrowLeft') {
			nextIndex = (index - 1 + TABS.length) % TABS.length;
		} else if (event.key === 'Home') {
			nextIndex = 0;
		} else if (event.key === 'End') {
			nextIndex = TABS.length - 1;
		} else if (event.key === 'Enter' || event.key === ' ') {
			event.preventDefault();
			activeTab = TABS[index].id;
			return;
		}

		if (nextIndex !== null) {
			event.preventDefault();
			const nextTab = TABS[nextIndex];
			activeTab = nextTab.id;
			tabRefs[nextTab.id]?.focus();
		}
	}

	function formatScannedAt(iso: string): string {
		const date = new Date(iso);
		if (Number.isNaN(date.getTime())) return iso;
		return date.toLocaleString('es-ES', {
			dateStyle: 'medium',
			timeStyle: 'short'
		});
	}
</script>

<div class="min-h-screen bg-obsidian-950 text-ink-primary">
	<ControlBar
		bind:domainValue={domainInput}
		isLoading={status === 'loading'}
		onScan={handleScan}
		onLoadDemo={handleLoadDemo}
	/>

	<main class="mx-auto max-w-6xl space-y-6 px-4 py-6 sm:px-6">
		{#if status === 'loading'}
			<section
				role="status"
				aria-busy="true"
				class="rounded border border-amber-500/60 bg-obsidian-900 p-5"
			>
				<p class="text-sm font-semibold text-amber-400">
					Auditoría pasiva en curso
				</p>
				<p class="mt-1.5 text-sm text-ink-secondary">
					Recopilando certificados en crt.sh, registros DNS (A, AAAA, MX, NS, TXT, SPF, DMARC) y cabeceras HTTP para{' '}
					<span class="font-mono text-ink-primary">{activeTarget}</span>.
				</p>
			</section>
		{/if}

		{#if status === 'error' && errorMessage}
			<section
				role="alert"
				class="rounded border border-status-danger/80 bg-obsidian-900 p-5"
			>
				<h2 class="text-sm font-semibold text-status-danger">
					No se pudo completar la auditoría
				</h2>
				<p class="mt-1.5 text-sm leading-relaxed text-ink-primary">
					{errorMessage}
				</p>
			</section>
		{/if}

		{#if report}
			<div class="space-y-5">
				<div class="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-muted">
					<div class="flex flex-wrap items-center gap-2">
						<span>
							Último muestreo: <strong class="font-mono text-ink-secondary">{formatScannedAt(report.scannedAt)}</strong>
						</span>
						{#if isDemoMode}
							<span class="rounded border border-amber-400/60 bg-obsidian-900 px-2 py-0.5 font-mono text-amber-400">
								Modo Demo Offline
							</span>
						{/if}
					</div>
					{#if report.diff}
						<span class="font-mono text-ink-secondary">
							Cambios previos: +{report.diff.added.length} / -{report.diff.removed.length}
						</span>
					{/if}
				</div>

				{#if report.diff && (report.diff.added.length > 0 || report.diff.removed.length > 0)}
					<section
						aria-label="Cambios respecto al escaneo anterior"
						class="rounded border border-border-subtle bg-obsidian-900 p-4"
					>
						<h2 class="text-xs font-semibold uppercase tracking-wider text-amber-400">
							Cambios de subdominios detectados ({formatScannedAt(report.diff.previousScanAt)})
						</h2>
						<div class="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
							<div class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-3">
								<p class="text-xs font-semibold text-status-ok">
									Nuevos ({report.diff.added.length})
								</p>
								{#if report.diff.added.length > 0}
									<ul class="mt-2 space-y-1 font-mono text-xs text-ink-primary">
										{#each report.diff.added as sub (sub)}
											<li class="break-all">+ {sub}</li>
										{/each}
									</ul>
								{:else}
									<p class="mt-2 text-xs text-ink-muted">Sin subdominios nuevos.</p>
								{/if}
							</div>
							<div class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-3">
								<p class="text-xs font-semibold text-status-danger">
									Retirados ({report.diff.removed.length})
								</p>
								{#if report.diff.removed.length > 0}
									<ul class="mt-2 space-y-1 font-mono text-xs text-ink-primary">
										{#each report.diff.removed as sub (sub)}
											<li class="break-all">- {sub}</li>
										{/each}
									</ul>
								{:else}
									<p class="mt-2 text-xs text-ink-muted">Sin subdominios retirados.</p>
								{/if}
							</div>
						</div>
					</section>
				{/if}

				{#if report.warnings.length > 0}
					<aside
						aria-label="Advertencias de recolección"
						class="rounded border border-amber-500/70 bg-obsidian-900 p-4"
					>
						<h2 class="text-xs font-semibold uppercase tracking-wider text-amber-400">
							Advertencias del escaneo
						</h2>
						<ul class="mt-2 list-disc space-y-1 pl-5 text-sm text-ink-secondary">
							{#each report.warnings as warning (warning)}
								<li>{warning}</li>
							{/each}
						</ul>
					</aside>
				{/if}

				<KpiStrip {report} />

				<section class="rounded border border-border-subtle/60 bg-obsidian-900">
					<div
						role="tablist"
						aria-label="Inspección técnica"
						class="flex flex-wrap gap-2 border-b border-border-subtle/50 p-3 sm:px-4"
					>
						{#each TABS as tab, index (tab.id)}
							<button
								bind:this={tabRefs[tab.id]}
								id={tab.tabId}
								type="button"
								role="tab"
								aria-selected={activeTab === tab.id ? 'true' : 'false'}
								aria-controls={tab.panelId}
								tabindex={activeTab === tab.id ? 0 : -1}
								onclick={() => selectTab(tab.id)}
								onkeydown={(event) => handleTabKeydown(event, index)}
								class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded border px-4 py-2 text-sm font-medium {activeTab ===
								tab.id
									? 'border-amber-500 bg-obsidian-800 text-amber-400'
									: 'border-border-subtle bg-obsidian-950 text-ink-secondary hover:border-amber-400 hover:text-ink-primary'}"
							>
								{tab.label}
							</button>
						{/each}
					</div>

					<div class="p-4 sm:p-5">
						<div
							id="panel-subdomains"
							role="tabpanel"
							aria-labelledby="tab-subdomains"
							tabindex={0}
							hidden={activeTab !== 'subdomains'}
						>
							<SubdomainsTab crt={report.crt} domain={report.domain} />
						</div>

						<div
							id="panel-dns"
							role="tabpanel"
							aria-labelledby="tab-dns"
							tabindex={0}
							hidden={activeTab !== 'dns'}
						>
							<DnsMailTab dns={report.dns} />
						</div>

						<div
							id="panel-http"
							role="tabpanel"
							aria-labelledby="tab-http"
							tabindex={0}
							hidden={activeTab !== 'http'}
						>
							<HttpHeadersTab http={report.http} />
						</div>

						<div
							id="panel-ai"
							role="tabpanel"
							aria-labelledby="tab-ai"
							tabindex={0}
							hidden={activeTab !== 'ai'}
						>
							<AiReportTab {report} {aiMarkdown} onAiGenerated={handleAiGenerated} />
						</div>
					</div>
				</section>
			</div>
		{:else if status === 'idle'}
			<section class="rounded border border-border-subtle/60 bg-obsidian-900 p-5">
				<h2 class="text-base font-semibold text-ink-primary">
					Consola lista para inspección pasiva
				</h2>
				<p class="mt-2 max-w-3xl text-sm leading-relaxed text-ink-secondary">
					Ingresa un dominio objetivo para consultar certificados públicos en crt.sh, validar políticas SPF y DMARC, auditar cabeceras HTTP de seguridad y exportar un reporte en Markdown. Si deseas evaluar la interfaz sin conexión al backend, selecciona <strong class="text-ink-primary">Cargar Demo</strong>.
				</p>
			</section>
		{/if}

		<HistoryDiffPanel onLoadReport={handleLoadFromHistory} refreshTrigger={historyRefresh} />
	</main>

	<footer class="mx-auto max-w-6xl border-t border-border-subtle/40 px-4 py-4 text-xs text-ink-muted sm:px-6">
		Surface Auditor opera exclusivamente con fuentes OSINT pasivas y consultas DNS/HTTP directas de solo lectura.
	</footer>
</div>
