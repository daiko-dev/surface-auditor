<script lang="ts">
	import { onDestroy } from 'svelte';
	import autoAnimate from '@formkit/auto-animate';
	import Check from 'lucide-svelte/icons/check';
	import Copy from 'lucide-svelte/icons/copy';
	import Search from 'lucide-svelte/icons/search';
	import { toast } from 'svelte-sonner';
	import type { HeaderSeverity, HttpScanResult } from '#lib/types.ts';

	type QuickFilter = 'all' | 'missing' | 'present' | 'high';

	interface Props {
		http: HttpScanResult;
	}

	let { http }: Props = $props();

	let query = $state('');
	let activeFilter = $state<QuickFilter>('all');
	let copiedHeader = $state<string | null>(null);
	let copyFailedHeader = $state<string | null>(null);
	let copyTimeoutId: ReturnType<typeof setTimeout> | null = null;

	onDestroy(() => {
		if (copyTimeoutId) clearTimeout(copyTimeoutId);
	});

	const SEVERITY_META: Record<HeaderSeverity, { label: string; textClass: string }> = {
		high: { label: 'Alta', textClass: 'text-rose-300' },
		medium: { label: 'Media', textClass: 'text-amber-300' },
		low: { label: 'Baja', textClass: 'text-ink-muted' }
	};

	let presentCount = $derived(http.headers.filter((h) => h.present).length);
	let postureRatio = $derived(http.headers.length > 0 ? presentCount / http.headers.length : 0);

	const FILTER_BUTTONS: Array<{ id: QuickFilter; label: string }> = [
		{ id: 'all', label: 'Todas' },
		{ id: 'missing', label: 'Ausentes' },
		{ id: 'present', label: 'Presentes' },
		{ id: 'high', label: 'Alta' }
	];

	let statusTone = $derived.by(() => {
		if (http.statusCode === null) {
			return { dotClass: 'bg-rose-400', textClass: 'text-rose-300' };
		}
		if (http.statusCode >= 500) {
			return { dotClass: 'bg-rose-400', textClass: 'text-rose-300' };
		}
		if (http.statusCode >= 400) {
			return { dotClass: 'bg-amber-400', textClass: 'text-amber-300' };
		}
		return { dotClass: 'bg-emerald-400', textClass: 'text-emerald-300' };
	});

	let chipCounts = $derived({
		all: http.headers.length,
		missing: http.headers.filter((h) => !h.present).length,
		present: http.headers.filter((h) => h.present).length,
		high: http.headers.filter((h) => h.severity === 'high').length
	});

	let filteredHeaders = $derived.by(() => {
		const term = query.trim().toLowerCase();
		return http.headers.filter((header) => {
			if (activeFilter === 'missing' && header.present) return false;
			if (activeFilter === 'present' && !header.present) return false;
			if (activeFilter === 'high' && header.severity !== 'high') return false;

			if (!term) return true;
			const statusLabel = header.present ? 'presente' : 'ausente';
			const severityLabel = SEVERITY_META[header.severity]?.label.toLowerCase() ?? '';
			return (
				header.name.toLowerCase().includes(term) ||
				statusLabel.includes(term) ||
				severityLabel.includes(term)
			);
		});
	});

	async function handleCopyRecommendation(headerName: string, recommendation: string) {
		if (copyTimeoutId) {
			clearTimeout(copyTimeoutId);
			copyTimeoutId = null;
		}
		copyFailedHeader = null;

		try {
			if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
				copiedHeader = null;
				copyFailedHeader = headerName;
				toast.error('Portapapeles bloqueado en este navegador.');
			} else {
				await navigator.clipboard.writeText(recommendation);
				copiedHeader = headerName;
				toast.success(`Recomendación de ${headerName} copiada`);
			}
		} catch {
			copiedHeader = null;
			copyFailedHeader = headerName;
			toast.error('No se pudo copiar la recomendación.');
		}

		copyTimeoutId = setTimeout(() => {
			copiedHeader = null;
			copyFailedHeader = null;
			copyTimeoutId = null;
		}, 2000);
	}
</script>

<div class="space-y-5">
	<div class="grid grid-cols-1 divide-y divide-white/[0.08] rounded-lg border border-white/[0.08] bg-obsidian-900 md:grid-cols-3 md:divide-x md:divide-y-0">
		<article class="flex min-w-0 flex-col justify-between gap-2 p-4">
			<h3 class="text-xs font-medium uppercase tracking-wider text-ink-muted">
				Estado HTTP
			</h3>
			<p class="flex items-center gap-2 font-mono text-lg font-semibold tabular-nums {statusTone.textClass}">
				<span class="h-2 w-2 shrink-0 rounded-full {statusTone.dotClass}" aria-hidden="true"></span>
				<span>{http.statusCode ?? 'Inaccesible'}</span>
			</p>
			<p class="break-all font-mono text-xs text-ink-muted">
				{http.url}
			</p>
		</article>

		<article class="flex min-w-0 flex-col justify-between gap-2 p-4">
			<h3 class="text-xs font-medium uppercase tracking-wider text-ink-muted">
				Server
			</h3>
			<p class="flex items-center gap-2 break-all font-mono text-sm font-medium {http.exposedStack.server != null ? 'text-amber-300' : 'text-ink-primary'}">
				<span
					class="h-2 w-2 shrink-0 rounded-full {http.exposedStack.server != null ? 'bg-amber-400' : 'bg-emerald-400'}"
					aria-hidden="true"
				></span>
				<span>{http.exposedStack.server ?? 'No expuesto'}</span>
			</p>
		</article>

		<article class="flex min-w-0 flex-col justify-between gap-2 p-4">
			<h3 class="text-xs font-medium uppercase tracking-wider text-ink-muted">
				X-Powered-By
			</h3>
			<p class="flex items-center gap-2 break-all font-mono text-sm font-medium {http.exposedStack.poweredBy != null ? 'text-amber-300' : 'text-ink-primary'}">
				<span
					class="h-2 w-2 shrink-0 rounded-full {http.exposedStack.poweredBy != null ? 'bg-amber-400' : 'bg-emerald-400'}"
					aria-hidden="true"
				></span>
				<span>{http.exposedStack.poweredBy ?? 'No expuesto'}</span>
			</p>
		</article>
	</div>

	<div class="space-y-3 rounded-lg border border-white/[0.08] bg-obsidian-900 p-3.5">
		<div class="flex flex-wrap items-center justify-between gap-2 text-xs">
			<span class="font-medium text-ink-secondary">
				Cobertura de cabeceras defensivas
			</span>
			<span class="font-mono tabular-nums text-ink-primary">
				{presentCount} / {http.headers.length} activas
			</span>
		</div>
		<div class="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
			<div
				class="h-full w-full origin-left rounded-full transition-transform duration-300 ease-out {postureRatio >= 0.8
					? 'bg-status-ok'
					: postureRatio >= 0.4
						? 'bg-status-warn'
						: 'bg-status-danger'}"
				style="transform: scaleX({postureRatio});"
			></div>
		</div>
	</div>

	<div class="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
		<div class="relative min-w-0 flex-1">
			<label for="headers-filter" class="sr-only">Filtrar cabeceras</label>
			<Search
				class="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-ink-muted"
				aria-hidden="true"
			/>
			<input
				id="headers-filter"
				type="search"
				placeholder="Filtrar cabeceras (ej. content-security-policy, ausente)"
				bind:value={query}
				class="min-h-[44px] w-full rounded-lg border border-white/35 bg-obsidian-900 py-2 pr-3.5 pl-10 text-sm text-ink-primary placeholder:text-ink-muted focus:border-[#E5E5E6] focus:outline-none"
			/>
		</div>

		<div class="flex flex-wrap items-center gap-2" role="group" aria-label="Filtros rápidos de cabeceras">
			{#each FILTER_BUTTONS as chip (chip.id)}
				{@const isSelected = activeFilter === chip.id}
				<button
					type="button"
					onclick={() => (activeFilter = chip.id)}
					aria-pressed={isSelected}
					class="inline-flex min-h-[44px] min-w-[44px] items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium transition-colors {isSelected
						? 'border-white/40 bg-white/[0.06] text-ink-primary'
						: 'border-[#5E626A] bg-transparent text-ink-secondary hover:border-[#8A8F98] hover:text-ink-primary'}"
				>
					<span>{chip.label}</span>
					<span class="font-mono text-[11px] tabular-nums text-ink-muted">
						{chipCounts[chip.id]}
					</span>
				</button>
			{/each}
		</div>
	</div>

	{#if http.headers.length === 0}
		<div class="rounded-lg border border-white/[0.08] bg-obsidian-900 p-4 text-sm text-ink-secondary">
			No se registraron cabeceras evaluadas para este objetivo.
		</div>
	{:else if filteredHeaders.length === 0}
		<div class="rounded-lg border border-white/[0.08] bg-obsidian-900 p-4 text-sm text-ink-secondary">
			No se encontraron cabeceras que coincidan con el filtro.
		</div>
	{:else}
		<ul
			use:autoAnimate
			class="divide-y divide-white/[0.06] rounded-lg border border-white/[0.08] bg-obsidian-900"
		>
			{#each filteredHeaders as header (header.name)}
				{@const severityMeta = SEVERITY_META[header.severity] ?? SEVERITY_META.medium}
				<li class="min-w-0 px-4 py-4">
					<div class="grid grid-cols-1 gap-3 md:grid-cols-[minmax(0,1.1fr)_minmax(0,0.9fr)_minmax(0,1.4fr)] md:items-start md:gap-4">
						<div class="min-w-0 space-y-1.5">
							<p class="break-all font-mono text-sm font-medium text-ink-primary">
								{header.name}
							</p>
							<div class="flex flex-wrap items-center gap-3 text-xs">
								<span class="inline-flex items-center gap-1.5 font-medium {header.present ? 'text-emerald-300' : 'text-rose-300'}">
									<span
										class="h-2 w-2 rounded-full {header.present ? 'bg-emerald-400' : 'bg-rose-400'}"
										aria-hidden="true"
									></span>
									<span>{header.present ? 'Presente' : 'Ausente'}</span>
								</span>
								<span class="font-medium {severityMeta.textClass}">
									Severidad: {severityMeta.label}
								</span>
							</div>
						</div>

						<div class="min-w-0">
							<code class="block break-all font-mono text-xs leading-relaxed text-ink-secondary">
								{header.present ? (header.value ?? 'Sin valor') : 'No configurada'}
							</code>
						</div>

						<div class="flex min-w-0 flex-col items-start justify-between gap-3 sm:flex-row sm:items-start">
							<p class="min-w-0 flex-1 text-sm leading-relaxed text-ink-secondary">
								{header.recommendation}
							</p>
							{#if !header.present}
								<button
									type="button"
									onclick={() => handleCopyRecommendation(header.name, header.recommendation)}
									class="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center gap-1.5 rounded-md border border-white/35 bg-transparent px-3 text-xs font-medium text-ink-primary transition-colors hover:border-white/60 hover:bg-white/[0.04]"
								>
									{#if copiedHeader === header.name}
										<Check class="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
										<span>Copiado</span>
									{:else if copyFailedHeader === header.name}
										<span>Portapapeles bloqueado</span>
									{:else}
										<Copy class="h-3.5 w-3.5" aria-hidden="true" />
										<span>Copiar</span>
									{/if}
								</button>
							{/if}
						</div>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</div>
