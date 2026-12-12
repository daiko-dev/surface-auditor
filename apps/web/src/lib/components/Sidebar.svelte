<script lang="ts">
	import { cubicOut } from 'svelte/easing';
	import { crossfade, fade, fly } from 'svelte/transition';
	import GitCompare from 'lucide-svelte/icons/git-compare';
	import Search from 'lucide-svelte/icons/search';
	import Terminal from 'lucide-svelte/icons/terminal';
	import X from 'lucide-svelte/icons/x';
	import type { HistorySummary, RiskLevel } from '#lib/types.ts';

	interface Props {
		history: HistorySummary[];
		isLoadingHistory?: boolean;
		historyError?: string | null;
		activeView: 'console' | 'diff';
		activeDomain?: string;
		hasReport?: boolean;
		mobileOpen?: boolean;
		onSelectView: (view: 'console' | 'diff') => void;
		onLoadScan: (id: number) => void;
		onOpenCommandPalette: () => void;
	}

	let {
		history,
		isLoadingHistory = false,
		historyError = null,
		activeView,
		activeDomain = '',
		hasReport = false,
		mobileOpen = $bindable(false),
		onSelectView,
		onLoadScan,
		onOpenCommandPalette
	}: Props = $props();

	const [sendPill, receivePill] = crossfade({
		duration: 200,
		easing: cubicOut
	});

	function motionDuration(ms: number): number {
		if (typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
			return 0;
		}
		return ms;
	}

	const RISK_DOT_CLASS: Record<RiskLevel, string> = {
		low: 'bg-emerald-400',
		medium: 'bg-amber-400',
		high: 'bg-orange-400',
		critical: 'bg-red-400'
	};

	function handleSelectView(view: 'console' | 'diff') {
		mobileOpen = false;
		onSelectView(view);
	}

	function handleLoadScan(id: number) {
		mobileOpen = false;
		onLoadScan(id);
	}

	function handleOpenPalette() {
		mobileOpen = false;
		onOpenCommandPalette();
	}

	function handleWindowKeydown(event: KeyboardEvent) {
		if (event.key === 'Escape' && mobileOpen) {
			mobileOpen = false;
		}
	}

	function formatScore(score: number): number {
		if (!Number.isFinite(score)) return 0;
		return Math.min(100, Math.max(0, Math.round(score)));
	}
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#snippet railContent(isMobile: boolean)}
	<div class="flex items-center justify-between gap-2 border-b border-white/[0.08] px-4 py-3.5">
		<div class="flex min-w-0 items-center gap-2.5">
			<svg
				width="18"
				height="18"
				viewBox="0 0 18 18"
				fill="none"
				aria-hidden="true"
				class="shrink-0 text-[#E5E5E6]"
			>
				<rect x="2" y="2" width="14" height="14" rx="3" stroke="currentColor" stroke-width="1.5" />
				<rect x="6" y="6" width="6" height="6" rx="1" stroke="currentColor" stroke-width="1.25" />
				<path
					d="M9 2v2.5M9 13.5V16M2 9h2.5M13.5 9H16"
					stroke="currentColor"
					stroke-width="1.25"
					stroke-linecap="round"
				/>
			</svg>
			<span class="truncate text-sm font-semibold text-ink-primary">
				Surface Auditor
			</span>
		</div>

		{#if isMobile}
			<button
				type="button"
				onclick={() => (mobileOpen = false)}
				aria-label="Cerrar menú lateral"
				class="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center rounded-md text-ink-secondary transition-colors hover:bg-obsidian-800 hover:text-ink-primary"
			>
				<X class="h-4 w-4" aria-hidden="true" />
			</button>
		{/if}
	</div>

	<div class="space-y-3 border-b border-white/[0.08] p-3">
		<button
			type="button"
			onclick={handleOpenPalette}
			class="flex min-h-[44px] min-w-[44px] w-full items-center justify-between gap-2 rounded-lg border border-[#5E626A] bg-obsidian-900 px-3 text-left text-xs text-ink-muted transition-colors hover:border-[#8A8F98] hover:text-ink-secondary"
		>
			<span class="flex min-w-0 items-center gap-2">
				<Search class="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
				<span class="truncate">Buscar o ejecutar...</span>
			</span>
			<kbd
				class="shrink-0 rounded border border-white/[0.08] bg-[#0C0D10] px-1.5 py-0.5 font-mono text-[10px] text-ink-muted"
			>
				Ctrl K
			</kbd>
		</button>

		<nav aria-label="Vistas principales" class="space-y-1">
			<button
				type="button"
				onclick={() => handleSelectView('console')}
				aria-current={activeView === 'console' ? 'page' : undefined}
				class="relative z-0 flex min-h-[44px] min-w-[44px] w-full items-center gap-2.5 rounded-md border px-2.5 py-2 text-left text-sm transition-colors {activeView ===
				'console'
					? 'border-[#5E626A] font-medium text-ink-primary'
					: 'border-transparent bg-transparent text-ink-secondary hover:bg-obsidian-800/60 hover:text-ink-primary'}"
			>
				{#if activeView === 'console'}
					<span
						in:receivePill={{ key: 'sidebar-nav' }}
						out:sendPill={{ key: 'sidebar-nav' }}
						aria-hidden="true"
						class="pointer-events-none absolute inset-0 -z-10 rounded-md bg-obsidian-800"
					></span>
				{/if}
				<Terminal class="h-4 w-4 shrink-0" aria-hidden="true" />
				<span>Consola</span>
			</button>

			<button
				type="button"
				onclick={() => handleSelectView('diff')}
				aria-current={activeView === 'diff' ? 'page' : undefined}
				class="relative z-0 flex min-h-[44px] min-w-[44px] w-full items-center gap-2.5 rounded-md border px-2.5 py-2 text-left text-sm transition-colors {activeView ===
				'diff'
					? 'border-[#5E626A] font-medium text-ink-primary'
					: 'border-transparent bg-transparent text-ink-secondary hover:bg-obsidian-800/60 hover:text-ink-primary'}"
			>
				{#if activeView === 'diff'}
					<span
						in:receivePill={{ key: 'sidebar-nav' }}
						out:sendPill={{ key: 'sidebar-nav' }}
						aria-hidden="true"
						class="pointer-events-none absolute inset-0 -z-10 rounded-md bg-obsidian-800"
					></span>
				{/if}
				<GitCompare class="h-4 w-4 shrink-0" aria-hidden="true" />
				<span>Evolución</span>
			</button>
		</nav>
	</div>

	<div class="flex-1 overflow-y-auto px-3 py-3">
		<div class="mb-1.5 flex items-center justify-between gap-2 px-2.5">
			<span class="text-xs font-medium text-ink-muted">Historial</span>
			{#if history.length > 0}
				<span class="font-mono text-[11px] tabular-nums text-ink-muted">
					{history.length}
				</span>
			{/if}
		</div>

		{#if isLoadingHistory && history.length === 0}
			<p role="status" class="px-2.5 py-2 text-xs text-ink-muted">
				Cargando historial...
			</p>
		{:else if historyError}
			<p class="px-2.5 py-2 text-xs text-ink-muted">
				{historyError}
			</p>
		{:else if history.length === 0}
			<p class="px-2.5 py-2 text-xs text-ink-muted">
				Sin auditorías previas
			</p>
		{:else}
			<ul class="space-y-0.5">
				{#each history as item (item.id)}
					{@const dotClass = RISK_DOT_CLASS[item.riskLevel] ?? RISK_DOT_CLASS.medium}
					{@const isCurrent = hasReport && activeDomain !== '' && item.domain === activeDomain}
					<li>
						<button
							type="button"
							onclick={() => handleLoadScan(item.id)}
							class="min-h-[44px] min-w-[44px] w-full flex items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-xs transition-colors hover:bg-obsidian-800 {isCurrent
								? 'bg-obsidian-800/70'
								: ''}"
						>
							<span class="flex min-w-0 items-center gap-2">
								<span class="h-1.5 w-1.5 shrink-0 rounded-full {dotClass}" aria-hidden="true"></span>
								<span class="truncate font-mono text-ink-primary">{item.domain}</span>
							</span>
							<span class="shrink-0 font-mono tabular-nums text-ink-muted">
								{formatScore(item.riskScore)}
							</span>
						</button>
					</li>
				{/each}
			</ul>
		{/if}
	</div>
{/snippet}

<aside
	aria-label="Barra lateral de navegación"
	class="hidden lg:flex lg:w-64 lg:flex-col lg:shrink-0 lg:sticky lg:top-0 lg:h-screen border-r border-white/[0.08] bg-[#0C0D10]"
>
	{@render railContent(false)}
</aside>

{#if mobileOpen}
	<div class="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Menú lateral">
		<div
			in:fly={{ x: -288, duration: motionDuration(240), easing: cubicOut }}
			out:fly={{ x: -288, duration: motionDuration(180), easing: cubicOut }}
			class="relative z-10 flex h-full w-72 max-w-[85vw] shrink-0 flex-col border-r border-white/[0.08] bg-[#0C0D10]"
		>
			{@render railContent(true)}
		</div>

		<button
			type="button"
			transition:fade={{ duration: motionDuration(180) }}
			onclick={() => (mobileOpen = false)}
			aria-label="Cerrar menú lateral"
			class="min-h-[44px] min-w-[44px] flex-1 bg-black/70"
		></button>
	</div>
{/if}
