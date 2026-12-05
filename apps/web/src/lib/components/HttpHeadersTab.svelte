<script lang="ts">
	import type { HeaderSeverity, HttpScanResult } from '#lib/types.ts';

	interface Props {
		http: HttpScanResult;
	}

	let { http }: Props = $props();

	let query = $state('');
	let copiedHeader = $state<string | null>(null);
	let copyFailedHeader = $state<string | null>(null);
	let copyTimeoutId: ReturnType<typeof setTimeout> | null = null;

	const SEVERITY_META: Record<HeaderSeverity, { label: string; toneClass: string }> = {
		high: { label: 'Alta', toneClass: 'text-status-danger border-status-danger/60' },
		medium: { label: 'Media', toneClass: 'text-amber-400 border-amber-400/50' },
		low: { label: 'Baja', toneClass: 'text-ink-secondary border-border-subtle' }
	};

	let filteredHeaders = $derived.by(() => {
		const term = query.trim().toLowerCase();
		if (!term) return http.headers;
		return http.headers.filter((header) => {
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
			} else {
				await navigator.clipboard.writeText(recommendation);
				copiedHeader = headerName;
			}
		} catch {
			copiedHeader = null;
			copyFailedHeader = headerName;
		}

		copyTimeoutId = setTimeout(() => {
			copiedHeader = null;
			copyFailedHeader = null;
			copyTimeoutId = null;
		}, 2000);
	}
</script>

<div class="space-y-5">
	<div class="grid grid-cols-1 gap-3 md:grid-cols-3">
		<article class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-4">
			<h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">
				Estado HTTP
			</h3>
			<p
				class="mt-2 font-mono text-lg font-semibold {http.statusCode === null
					? 'text-status-danger'
					: 'text-ink-primary'}"
			>
				{http.statusCode === null ? 'Inaccesible (sin respuesta HTTP)' : http.statusCode}
			</p>
			<p class="mt-1.5 break-all font-mono text-xs text-ink-muted">
				{http.url}
			</p>
		</article>

		<article class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-4">
			<h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">
				Cabecera Server
			</h3>
			<p class="mt-2 break-all font-mono text-sm font-medium text-ink-primary">
				{http.exposedStack.server ?? 'No expuesto'}
			</p>
			<p class="mt-1.5 text-xs text-ink-muted">
				Huella de servidor HTTP
			</p>
		</article>

		<article class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-4">
			<h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">
				Cabecera X-Powered-By
			</h3>
			<p class="mt-2 break-all font-mono text-sm font-medium text-ink-primary">
				{http.exposedStack.poweredBy ?? 'No expuesto'}
			</p>
			<p class="mt-1.5 text-xs text-ink-muted">
				Tecnología de aplicación expuesta
			</p>
		</article>
	</div>

	<div class="min-w-0">
		<label
			for="headers-filter"
			class="mb-1.5 block text-xs font-medium uppercase tracking-wider text-ink-secondary"
		>
			Filtrar cabeceras de seguridad
		</label>
		<input
			id="headers-filter"
			type="search"
			placeholder="Buscar por nombre o estado (ej. content-security-policy, ausente)"
			bind:value={query}
			class="min-h-[44px] w-full rounded border border-border-subtle bg-obsidian-800 px-3.5 py-2 text-sm text-ink-primary placeholder:text-ink-muted focus:border-amber-400 focus:outline-none"
		/>
	</div>

	{#if http.headers.length === 0}
		<div class="rounded border border-border-subtle/60 bg-obsidian-800 p-4 text-sm text-ink-secondary">
			No se registraron cabeceras evaluadas para este objetivo.
		</div>
	{:else if filteredHeaders.length === 0}
		<div class="rounded border border-border-subtle/60 bg-obsidian-800 p-4 text-sm text-ink-secondary">
			No se encontraron cabeceras que coincidan con el filtro.
		</div>
	{:else}
		<ul class="space-y-3">
			{#each filteredHeaders as header (header.name)}
				{@const severityMeta = SEVERITY_META[header.severity] ?? SEVERITY_META.medium}
				<li class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-4">
					<div class="grid grid-cols-1 gap-3 md:grid-cols-[minmax(0,1.2fr)_minmax(0,0.8fr)_minmax(0,1.4fr)] md:items-start">
						<div class="min-w-0 space-y-2">
							<div class="flex flex-wrap items-center gap-2">
								<span class="break-all font-mono text-sm font-semibold text-ink-primary">
									{header.name}
								</span>
							</div>
							<div class="flex flex-wrap items-center gap-2">
								<span
									class="rounded border px-2 py-0.5 text-xs font-semibold {header.present
										? 'border-status-ok/50 text-status-ok'
										: 'border-status-danger/60 text-status-danger'}"
								>
									{header.present ? 'Presente' : 'Ausente'}
								</span>
								<span class="rounded border px-2 py-0.5 text-xs font-medium {severityMeta.toneClass}">
									Severidad: {severityMeta.label}
								</span>
							</div>
						</div>

						<div class="min-w-0">
							<span class="block text-xs uppercase tracking-wider text-ink-muted">Valor observado</span>
							<code class="mt-1 block break-all font-mono text-xs text-ink-secondary">
								{header.present ? (header.value ?? 'Sin valor') : 'No configurada'}
							</code>
						</div>

						<div class="min-w-0 space-y-2">
							<span class="block text-xs uppercase tracking-wider text-ink-muted">Recomendación técnica</span>
							<p class="text-sm leading-relaxed text-ink-secondary">
								{header.recommendation}
							</p>
							{#if !header.present}
								<button
									type="button"
									onclick={() => handleCopyRecommendation(header.name, header.recommendation)}
									class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded border border-border-subtle bg-obsidian-900 px-3.5 py-2 text-xs font-medium text-ink-primary transition-colors hover:border-amber-400 hover:text-amber-400"
								>
									{copiedHeader === header.name
										? 'Copiado'
										: copyFailedHeader === header.name
											? 'Portapapeles bloqueado'
											: 'Copiar'}
								</button>
							{/if}
						</div>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</div>
