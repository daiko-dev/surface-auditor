<script lang="ts">
	import type { CrtScanResult } from '#lib/types.ts';

	interface Props {
		crt: CrtScanResult;
		domain: string;
	}

	let { crt, domain }: Props = $props();

	let query = $state('');
	let copyStatus = $state<'idle' | 'copied' | 'error'>('idle');
	let copyTimeoutId: ReturnType<typeof setTimeout> | null = null;

	let uniqueSubdomains = $derived(Array.from(new Set(crt.subdomains)));

	let filteredSubdomains = $derived.by(() => {
		const term = query.trim().toLowerCase();
		if (!term) return uniqueSubdomains;
		return uniqueSubdomains.filter((sub) => sub.toLowerCase().includes(term));
	});

	async function handleCopyAll() {
		const target = filteredSubdomains.length > 0 ? filteredSubdomains : uniqueSubdomains;
		if (target.length === 0) return;

		if (copyTimeoutId) {
			clearTimeout(copyTimeoutId);
			copyTimeoutId = null;
		}

		try {
			if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
				copyStatus = 'error';
			} else {
				await navigator.clipboard.writeText(target.join('\n'));
				copyStatus = 'copied';
			}
		} catch {
			copyStatus = 'error';
		}

		copyTimeoutId = setTimeout(() => {
			copyStatus = 'idle';
			copyTimeoutId = null;
		}, 2000);
	}
</script>

<div class="space-y-4">
	<div class="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
		<div class="min-w-0 flex-1">
			<label
				for="subdomain-filter"
				class="mb-1.5 block text-xs font-medium uppercase tracking-wider text-ink-secondary"
			>
				Filtrar subdominios de {domain}
			</label>
			<input
				id="subdomain-filter"
				type="search"
				placeholder="Buscar por prefijo o nombre (ej. api, staging)"
				bind:value={query}
				class="min-h-[44px] w-full rounded border border-border-subtle bg-obsidian-800 px-3.5 py-2 text-sm text-ink-primary placeholder:text-ink-muted focus:border-amber-400 focus:outline-none"
			/>
		</div>

		<div class="flex flex-wrap items-center gap-2">
			<button
				type="button"
				onclick={handleCopyAll}
				disabled={uniqueSubdomains.length === 0}
				aria-disabled={uniqueSubdomains.length === 0}
				class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded border border-border-subtle bg-obsidian-800 px-4 py-2 text-sm font-medium text-ink-primary transition-colors hover:border-amber-400 hover:text-amber-400 disabled:opacity-50"
			>
				{copyStatus === 'copied'
					? 'Copiado'
					: copyStatus === 'error'
						? 'Portapapeles bloqueado'
						: 'Copiar todos'}
			</button>
		</div>
	</div>

	<div class="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-muted">
		<span>
			Mostrando <strong class="font-mono text-ink-secondary">{filteredSubdomains.length}</strong> de{' '}
			<strong class="font-mono text-ink-secondary">{uniqueSubdomains.length}</strong> subdominios únicos
		</span>
		<span class="font-mono">Total crt.sh: {crt.total}</span>
	</div>

	{#if uniqueSubdomains.length === 0}
		<div class="rounded border border-border-subtle/60 bg-obsidian-800 p-4 text-sm text-ink-secondary">
			No se registraron subdominios públicos en certificados de transparencia para este dominio.
		</div>
	{:else if filteredSubdomains.length === 0}
		<div class="rounded border border-border-subtle/60 bg-obsidian-800 p-4 text-sm text-ink-secondary">
			No se encontraron subdominios que coincidan con el filtro.
		</div>
	{:else}
		<ul class="grid grid-cols-1 gap-2 md:grid-cols-2">
			{#each filteredSubdomains as subdomain (subdomain)}
				<li class="min-w-0 rounded border border-border-subtle/50 bg-obsidian-800 px-3.5 py-2.5">
					<span class="block break-all font-mono text-sm text-ink-primary">{subdomain}</span>
				</li>
			{/each}
		</ul>
	{/if}
</div>
