<script lang="ts">
	import { onMount } from 'svelte';
	import { cubicOut } from 'svelte/easing';
	import { crossfade, fly } from 'svelte/transition';
	import AlertTriangle from 'lucide-svelte/icons/alert-triangle';
	import Download from 'lucide-svelte/icons/download';
	import GitCompare from 'lucide-svelte/icons/git-compare';
	import Network from 'lucide-svelte/icons/network';
	import Server from 'lucide-svelte/icons/server';
	import ShieldAlert from 'lucide-svelte/icons/shield-alert';
	import Sparkles from 'lucide-svelte/icons/sparkles';
	import { toast } from 'svelte-sonner';
	import { ApiClientError, fetchHistory, fetchScanById, runScan } from '#lib/api.ts';
	import AiReportTab from '#lib/components/AiReportTab.svelte';
	import CommandPalette from '#lib/components/CommandPalette.svelte';
	import ControlBar from '#lib/components/ControlBar.svelte';
	import DnsMailTab from '#lib/components/DnsMailTab.svelte';
	import HistoryDiffPanel from '#lib/components/HistoryDiffPanel.svelte';
	import HttpHeadersTab from '#lib/components/HttpHeadersTab.svelte';
	import IdleHero from '#lib/components/IdleHero.svelte';
	import KpiStrip from '#lib/components/KpiStrip.svelte';
	import ScanningTelemetry from '#lib/components/ScanningTelemetry.svelte';
	import Sidebar from '#lib/components/Sidebar.svelte';
	import SubdomainsTab from '#lib/components/SubdomainsTab.svelte';
	import { DEMO_REPORT } from '#lib/demo.ts';
	import { buildMarkdownReport, downloadMarkdownFile, sanitizeReportFilename } from '#lib/export.ts';
	import type { HistorySummary, ScanReport } from '#lib/types.ts';

	type ConsoleStatus = 'idle' | 'loading' | 'success' | 'error';
	type TabId = 'subdomains' | 'dns' | 'http' | 'ai';
	type ActiveView = 'console' | 'diff';

	const TABS: Array<{
		id: TabId;
		label: string;
		tabId: string;
		panelId: string;
		icon: typeof Network;
	}> = [
		{
			id: 'subdomains',
			label: 'Subdominios',
			tabId: 'tab-subdomains',
			panelId: 'panel-subdomains',
			icon: Network
		},
		{
			id: 'dns',
			label: 'DNS y Correo',
			tabId: 'tab-dns',
			panelId: 'panel-dns',
			icon: Server
		},
		{
			id: 'http',
			label: 'Cabeceras HTTP',
			tabId: 'tab-http',
			panelId: 'panel-http',
			icon: ShieldAlert
		},
		{
			id: 'ai',
			label: 'Reporte IA y Exportación',
			tabId: 'tab-ai',
			panelId: 'panel-ai',
			icon: Sparkles
		}
	];

	let status = $state<ConsoleStatus>('idle');
	let activeView = $state<ActiveView>('console');
	let report = $state.raw<ScanReport | null>(null);
	let activeTab = $state<TabId>('subdomains');
	let aiMarkdown = $state<string | null>(null);
	let errorMessage = $state<string | null>(null);
	let domainInput = $state('');
	let activeTarget = $state('');
	let isDemoMode = $state(false);
	let paletteOpen = $state(false);
	let mobileSidebarOpen = $state(false);

	let history = $state<HistorySummary[]>([]);
	let isLoadingHistory = $state(true);
	let historyError = $state<string | null>(null);
	let loadingScanId = $state<number | null>(null);

	let tabRefs = $state<Record<TabId, HTMLButtonElement | undefined>>({
		subdomains: undefined,
		dns: undefined,
		http: undefined,
		ai: undefined
	});

	let scanRequestSeq = 0;

	const [sendTabPill, receiveTabPill] = crossfade({
		duration: 200,
		easing: cubicOut
	});

	function motionMs(ms: number): number {
		if (typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
			return 0;
		}
		return ms;
	}

	function resolveWarningTargetTab(warning: string): TabId {
		const lower = warning.toLowerCase();
		if (/(spf|dmarc|dns|mx|txt)/.test(lower)) return 'dns';
		if (/(http|cabecera|server|x-powered-by|csp|hsts)/.test(lower)) return 'http';
		if (/(subdominio|crt\.sh|certificado)/.test(lower)) return 'subdomains';
		return 'http';
	}

	let hasComparableDomains = $derived.by(() => {
		const counts = new Map<string, number>();
		for (const item of history) {
			const next = (counts.get(item.domain) ?? 0) + 1;
			if (next >= 2) return true;
			counts.set(item.domain, next);
		}
		return false;
	});

	async function loadHistory() {
		isLoadingHistory = true;
		historyError = null;
		try {
			history = await fetchHistory(20);
		} catch {
			historyError = 'Historial no disponible temporalmente en este entorno.';
		} finally {
			isLoadingHistory = false;
		}
	}

	onMount(() => {
		void loadHistory();

		const handleGlobalKeydown = (event: KeyboardEvent) => {
			if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
				event.preventDefault();
				paletteOpen = !paletteOpen;
			}
		};

		window.addEventListener('keydown', handleGlobalKeydown);
		return () => window.removeEventListener('keydown', handleGlobalKeydown);
	});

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
		activeView = 'console';
		activeTarget = domain;
		domainInput = domain;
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
			void loadHistory();
			toast.success(`Auditoría completada: ${result.domain}`);
		} catch (err) {
			if (currentSeq !== scanRequestSeq) return;
			errorMessage = formatScanError(err);
			status = 'error';
			toast.error('No se pudo completar la auditoría');
		}
	}

	function handleLoadDemo() {
		scanRequestSeq += 1;
		activeView = 'console';
		report = DEMO_REPORT;
		domainInput = DEMO_REPORT.domain;
		activeTarget = DEMO_REPORT.domain;
		aiMarkdown = null;
		errorMessage = null;
		isDemoMode = true;
		status = 'success';
		activeTab = 'subdomains';
		toast.success('Dataset demo cargado');
	}

	async function handleLoadScanById(id: number) {
		if (loadingScanId !== null) return;
		loadingScanId = id;
		try {
			const loaded = await fetchScanById(id);
			scanRequestSeq += 1;
			activeView = 'console';
			report = loaded;
			domainInput = loaded.domain;
			activeTarget = loaded.domain;
			aiMarkdown = null;
			errorMessage = null;
			isDemoMode = false;
			status = 'success';
			activeTab = 'subdomains';
			toast.success(`Cargado: ${loaded.domain}`);
		} catch {
			toast.error('No se pudo cargar la auditoría seleccionada');
		} finally {
			loadingScanId = null;
		}
	}

	function handleAiGenerated(markdown: string) {
		aiMarkdown = markdown;
	}

	function handleDownloadMarkdown() {
		if (!report) return;
		const content = buildMarkdownReport(report, aiMarkdown);
		const filename = sanitizeReportFilename(report.domain);
		downloadMarkdownFile(filename, content);
		toast.success(`Informe descargado: ${filename}`);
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

	function getTabBadge(tabId: TabId): string | null {
		if (!report) return null;
		if (tabId === 'subdomains') {
			return String(new Set(report.crt.subdomains).size);
		}
		if (tabId === 'http') {
			if (report.http.statusCode === null) return '!';
			return String(report.http.missingCount);
		}
		return null;
	}
</script>

<div class="flex min-h-screen bg-obsidian-950 text-ink-primary">
	<Sidebar
		{history}
		{isLoadingHistory}
		{historyError}
		{activeView}
		activeDomain={report?.domain ?? ''}
		hasReport={report !== null}
		bind:mobileOpen={mobileSidebarOpen}
		onSelectView={(view) => (activeView = view)}
		onLoadScan={handleLoadScanById}
		onOpenCommandPalette={() => (paletteOpen = true)}
	/>

	<div class="flex min-w-0 flex-1 flex-col">
		<ControlBar
			bind:domainValue={domainInput}
			isLoading={status === 'loading'}
			onScan={handleScan}
			onLoadDemo={handleLoadDemo}
			onOpenMobileMenu={() => (mobileSidebarOpen = true)}
		/>

		<CommandPalette
			bind:open={paletteOpen}
			hasReport={report !== null}
			onScan={handleScan}
			onLoadDemo={handleLoadDemo}
			onSelectView={(view) => (activeView = view)}
			onSelectTab={(tab) => {
				activeView = 'console';
				activeTab = tab;
			}}
			onDownloadMarkdown={handleDownloadMarkdown}
		/>

		<main class="mx-auto w-full max-w-5xl flex-1 space-y-6 px-4 py-6 sm:px-8">
			{#if activeView === 'diff'}
				<HistoryDiffPanel {history} {isLoadingHistory} {historyError} />
			{:else}
				{#if status === 'loading'}
					<div in:fly={{ y: 6, duration: motionMs(200), easing: cubicOut }}>
						<ScanningTelemetry target={activeTarget} />
					</div>
				{/if}

				{#if status === 'error' && errorMessage}
					<section
						role="alert"
						in:fly={{ y: 6, duration: motionMs(180), easing: cubicOut }}
						class="rounded-lg border border-status-danger/50 bg-obsidian-900 p-4"
					>
						<div class="flex items-start gap-3">
							<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0 text-status-danger" aria-hidden="true" />
							<div class="min-w-0">
								<p class="text-sm font-medium text-status-danger">
									No se pudo completar la auditoría
								</p>
								<p class="mt-1 text-sm text-ink-secondary">
									{errorMessage}
								</p>
							</div>
						</div>
					</section>
				{/if}

				{#if report}
					<div class="space-y-5" in:fly={{ y: 8, duration: motionMs(220), easing: cubicOut }}>
						<div class="flex flex-wrap items-center justify-between gap-3">
							<div class="min-w-0 flex flex-wrap items-center gap-2.5">
								<h2 class="truncate font-mono text-lg font-semibold text-ink-primary">
									{report.domain}
								</h2>
								<span class="font-mono text-xs text-ink-muted">
									{formatScannedAt(report.scannedAt)}
								</span>
								{#if isDemoMode}
									<span class="rounded border border-white/[0.12] bg-obsidian-900 px-2 py-0.5 font-mono text-xs text-ink-secondary">
										Demo
									</span>
								{/if}
							</div>

							<button
								type="button"
								onclick={handleDownloadMarkdown}
								class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center gap-2 rounded-lg border border-[#5E626A] bg-obsidian-900 px-3.5 text-xs font-medium text-ink-secondary transition-colors hover:bg-obsidian-800 hover:text-ink-primary"
							>
								<Download class="h-3.5 w-3.5" aria-hidden="true" />
								<span>Exportar .md</span>
							</button>
						</div>

						<KpiStrip {report} />

						{#if (report.diff && (report.diff.added.length > 0 || report.diff.removed.length > 0)) || report.warnings.length > 0}
							<section
								aria-label="Hallazgos y cambios del muestreo"
								class="divide-y divide-white/[0.06] rounded-lg border border-white/[0.08] bg-obsidian-900"
							>
								{#if report.diff && (report.diff.added.length > 0 || report.diff.removed.length > 0)}
									<div class="p-4">
										<div class="flex flex-wrap items-center justify-between gap-2 text-xs">
											<button
												type="button"
												onclick={() => (activeTab = 'subdomains')}
												class="inline-flex min-h-[44px] items-center gap-2 font-medium text-ink-primary hover:underline underline-offset-4"
											>
												<GitCompare class="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
												<span>Cambios respecto al escaneo previo ({formatScannedAt(report.diff.previousScanAt)})</span>
											</button>
											<span class="font-mono text-ink-muted">
												+{report.diff.added.length} / -{report.diff.removed.length}
											</span>
										</div>
										<div class="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
											{#if report.diff.added.length > 0}
												<ul class="space-y-1 font-mono text-xs text-status-ok">
													{#each report.diff.added as sub (sub)}
														<li class="break-all">+ {sub}</li>
													{/each}
												</ul>
											{/if}
											{#if report.diff.removed.length > 0}
												<ul class="space-y-1 font-mono text-xs text-status-danger">
													{#each report.diff.removed as sub (sub)}
														<li class="break-all">- {sub}</li>
													{/each}
												</ul>
											{/if}
										</div>
									</div>
								{/if}

								{#if report.warnings.length > 0}
									<aside aria-label="Advertencias de recolección" class="p-4">
										<p class="flex items-center gap-2 text-xs font-medium text-status-warn">
											<AlertTriangle class="h-3.5 w-3.5" aria-hidden="true" />
											<span>Advertencias ({report.warnings.length})</span>
										</p>
										<ul class="mt-2 space-y-1 text-sm text-ink-secondary">
											{#each report.warnings as warning (warning)}
												<li>
													<button
														type="button"
														onclick={() => (activeTab = resolveWarningTargetTab(warning))}
														class="inline-flex min-h-[44px] w-full items-center justify-between gap-3 rounded-md px-2 py-1.5 text-left text-sm text-ink-secondary transition-colors hover:bg-obsidian-800/60 hover:text-ink-primary"
													>
														<span>{warning}</span>
														<span class="shrink-0 font-mono text-xs text-ink-muted">Revisar</span>
													</button>
												</li>
											{/each}
										</ul>
									</aside>
								{/if}
							</section>
						{/if}

						<section class="rounded-lg border border-white/[0.08] bg-obsidian-900">
							<div
								role="tablist"
								aria-label="Inspección técnica"
								class="flex flex-wrap gap-1 border-b border-white/[0.08] px-3 py-2"
							>
								{#each TABS as tab, index (tab.id)}
									{@const TabIcon = tab.icon}
									{@const badge = getTabBadge(tab.id)}
									{@const isSelected = activeTab === tab.id}
									<button
										bind:this={tabRefs[tab.id]}
										id={tab.tabId}
										type="button"
										role="tab"
										aria-selected={isSelected ? 'true' : 'false'}
										aria-controls={tab.panelId}
										tabindex={isSelected ? 0 : -1}
										onclick={() => selectTab(tab.id)}
										onkeydown={(event) => handleTabKeydown(event, index)}
										class="relative z-0 inline-flex min-h-[44px] min-w-[44px] items-center justify-center gap-2 rounded-md border px-3.5 py-2 text-sm font-medium transition-colors {isSelected
											? 'border-[#656971] text-ink-primary'
											: 'border-transparent text-ink-muted hover:bg-obsidian-800/50 hover:text-ink-primary'}"
									>
										{#if isSelected}
											<span
												in:receiveTabPill={{ key: 'workspace-tab-pill' }}
												out:sendTabPill={{ key: 'workspace-tab-pill' }}
												aria-hidden="true"
												class="pointer-events-none absolute inset-0 -z-10 rounded-md bg-obsidian-800"
											></span>
										{/if}
										<TabIcon class="h-4 w-4 shrink-0" strokeWidth={1.6} aria-hidden="true" />
										<span>{tab.label}</span>
										{#if badge}
											<span class="font-mono text-xs text-ink-muted">{badge}</span>
										{/if}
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
									{#if activeTab === 'subdomains'}
										<div in:fly={{ y: 6, duration: motionMs(170), easing: cubicOut }}>
											<SubdomainsTab crt={report.crt} domain={report.domain} />
										</div>
									{/if}
								</div>

								<div
									id="panel-dns"
									role="tabpanel"
									aria-labelledby="tab-dns"
									tabindex={0}
									hidden={activeTab !== 'dns'}
								>
									{#if activeTab === 'dns'}
										<div in:fly={{ y: 6, duration: motionMs(170), easing: cubicOut }}>
											<DnsMailTab dns={report.dns} />
										</div>
									{/if}
								</div>

								<div
									id="panel-http"
									role="tabpanel"
									aria-labelledby="tab-http"
									tabindex={0}
									hidden={activeTab !== 'http'}
								>
									{#if activeTab === 'http'}
										<div in:fly={{ y: 6, duration: motionMs(170), easing: cubicOut }}>
											<HttpHeadersTab http={report.http} />
										</div>
									{/if}
								</div>

								<div
									id="panel-ai"
									role="tabpanel"
									aria-labelledby="tab-ai"
									tabindex={0}
									hidden={activeTab !== 'ai'}
								>
									{#if activeTab === 'ai'}
										<div in:fly={{ y: 6, duration: motionMs(170), easing: cubicOut }}>
											<AiReportTab {report} {aiMarkdown} onAiGenerated={handleAiGenerated} />
										</div>
									{/if}
								</div>
							</div>
						</section>
					</div>
				{:else if status === 'idle'}
					<IdleHero
						onLoadDemo={handleLoadDemo}
						onOpenCommandPalette={() => (paletteOpen = true)}
					/>

					{#if hasComparableDomains}
						<HistoryDiffPanel {history} {isLoadingHistory} {historyError} />
					{/if}
				{/if}
			{/if}
		</main>

		<footer class="mx-auto flex w-full max-w-5xl flex-wrap items-center justify-between gap-2 border-t border-white/[0.08] px-4 py-4 text-xs text-ink-muted sm:px-8">
			<span>
				Uso ético: Surface Auditor realiza únicamente recolección OSINT pasiva y consultas DNS/HTTP de solo lectura.
			</span>
			<span class="font-mono text-ink-secondary">Ctrl+K</span>
		</footer>
	</div>
</div>
