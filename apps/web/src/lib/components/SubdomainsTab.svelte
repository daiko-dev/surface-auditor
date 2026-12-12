<script lang="ts">
	import { onDestroy } from 'svelte';
	import { cubicOut } from 'svelte/easing';
	import { crossfade } from 'svelte/transition';
	import autoAnimate from '@formkit/auto-animate';
	import Check from 'lucide-svelte/icons/check';
	import Copy from 'lucide-svelte/icons/copy';
	import List from 'lucide-svelte/icons/list';
	import Network from 'lucide-svelte/icons/network';
	import Search from 'lucide-svelte/icons/search';
	import { toast } from 'svelte-sonner';
	import type { CrtScanResult } from '#lib/types.ts';
	import { classifySubdomain, SUBDOMAIN_ROLE_META, type SubdomainRole } from '#lib/utils.ts';

	interface Props {
		crt: CrtScanResult;
		domain: string;
	}

	let { crt, domain }: Props = $props();

	const FACET_ORDER: SubdomainRole[] = [
		'root',
		'api',
		'staging',
		'cdn',
		'mail',
		'auth',
		'app',
		'other'
	];

	let query = $state('');
	let selectedRole = $state<'all' | SubdomainRole>('all');
	let viewMode = $state<'list' | 'topology'>('list');
	let copyAllStatus = $state<'idle' | 'copied' | 'error'>('idle');
	let copiedRow = $state<string | null>(null);

	let copyAllTimeoutId: ReturnType<typeof setTimeout> | null = null;
	let copyRowTimeoutId: ReturnType<typeof setTimeout> | null = null;

	const [sendFacet, receiveFacet] = crossfade({
		duration: 180,
		easing: cubicOut
	});

	onDestroy(() => {
		if (copyAllTimeoutId) clearTimeout(copyAllTimeoutId);
		if (copyRowTimeoutId) clearTimeout(copyRowTimeoutId);
	});

	let uniqueSubdomains = $derived(
		Array.from(
			new Set(
				crt.subdomains
					.map((item) => item.trim())
					.filter((item) => item.length > 0)
			)
		)
	);

	let safeCrtTotal = $derived(
		Number.isFinite(crt.total) ? Math.max(0, Math.trunc(crt.total)) : uniqueSubdomains.length
	);

	let classifiedSubdomains = $derived(
		uniqueSubdomains.map((host) => ({
			host,
			role: classifySubdomain(host, domain)
		}))
	);

	let roleCounts = $derived.by(() => {
		const counts: Record<SubdomainRole, number> = {
			root: 0,
			api: 0,
			staging: 0,
			cdn: 0,
			mail: 0,
			auth: 0,
			app: 0,
			other: 0
		};
		for (const item of classifiedSubdomains) {
			counts[item.role] += 1;
		}
		return counts;
	});

	let availableFacets = $derived(
		FACET_ORDER.filter((role) => roleCounts[role] > 0)
	);

	$effect(() => {
		if (selectedRole !== 'all' && roleCounts[selectedRole] === 0) {
			selectedRole = 'all';
		}
	});

	let filteredItems = $derived.by(() => {
		const term = query.trim().toLowerCase();
		return classifiedSubdomains.filter((item) => {
			if (selectedRole !== 'all' && item.role !== selectedRole) {
				return false;
			}
			if (!term) return true;
			const roleLabel = SUBDOMAIN_ROLE_META[item.role].label.toLowerCase();
			return item.host.toLowerCase().includes(term) || roleLabel.includes(term);
		});
	});

	let filteredSubdomains = $derived(filteredItems.map((item) => item.host));

	let topologyCrt = $derived<CrtScanResult>({
		subdomains: filteredSubdomains,
		total: filteredSubdomains.length
	});

	function toggleViewMode() {
		viewMode = viewMode === 'list' ? 'topology' : 'list';
	}

	async function handleCopyAll() {
		if (filteredSubdomains.length === 0) return;

		if (copyAllTimeoutId) {
			clearTimeout(copyAllTimeoutId);
			copyAllTimeoutId = null;
		}

		try {
			if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
				copyAllStatus = 'error';
				toast.error('Portapapeles no disponible en este navegador.');
			} else {
				await navigator.clipboard.writeText(filteredSubdomains.join('\n'));
				copyAllStatus = 'copied';
				const label =
					filteredSubdomains.length === 1
						? '1 subdominio copiado al portapapeles'
						: `${filteredSubdomains.length} subdominios copiados al portapapeles`;
				toast.success(label);
			}
		} catch {
			copyAllStatus = 'error';
			toast.error('No se pudo copiar al portapapeles.');
		}

		copyAllTimeoutId = setTimeout(() => {
			copyAllStatus = 'idle';
			copyAllTimeoutId = null;
		}, 2000);
	}

	async function handleCopySingle(subdomain: string) {
		if (copyRowTimeoutId) {
			clearTimeout(copyRowTimeoutId);
			copyRowTimeoutId = null;
		}

		try {
			if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
				toast.error('Portapapeles no disponible en este navegador.');
				return;
			}
			await navigator.clipboard.writeText(subdomain);
			copiedRow = subdomain;
			toast.success(`Copiado: ${subdomain}`);
		} catch {
			toast.error('No se pudo copiar al portapapeles.');
			return;
		}

		copyRowTimeoutId = setTimeout(() => {
			copiedRow = null;
			copyRowTimeoutId = null;
		}, 2000);
	}

	function handleTopologyCopy(subdomain: string) {
		if (copyRowTimeoutId) {
			clearTimeout(copyRowTimeoutId);
			copyRowTimeoutId = null;
		}
		copiedRow = subdomain;
		copyRowTimeoutId = setTimeout(() => {
			copiedRow = null;
			copyRowTimeoutId = null;
		}, 2000);
	}
</script>

<div class="space-y-4">
	<label for="subdomain-filter" class="sr-only">
		Filtrar subdominios de {domain}
	</label>
	<div class="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
		<div class="relative min-w-0 flex-1">
			<Search
				class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-muted"
				aria-hidden="true"
			/>
			<input
				id="subdomain-filter"
				type="search"
				placeholder="Filtrar por nombre o rol (ej. api, staging)"
				bind:value={query}
				class="min-h-[44px] w-full rounded-lg border border-[rgba(255,255,255,0.36)] bg-obsidian-950 py-2 pl-9 pr-3 text-sm text-ink-primary placeholder:text-ink-muted focus:border-[#E5E5E6] focus:outline-none"
			/>
		</div>

		<div class="flex flex-wrap items-center gap-2">
			<button
				type="button"
				onclick={toggleViewMode}
				aria-pressed={viewMode === 'topology'}
				class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center gap-1.5 rounded-lg border border-[rgba(255,255,255,0.36)] bg-obsidian-900 px-3.5 py-2 text-xs font-medium text-ink-secondary transition-colors hover:border-[rgba(255,255,255,0.58)] hover:bg-obsidian-800 hover:text-ink-primary"
			>
				{#if viewMode === 'list'}
					<Network class="h-4 w-4 shrink-0" aria-hidden="true" />
					<span>Mapa de red</span>
				{:else}
					<List class="h-4 w-4 shrink-0" aria-hidden="true" />
					<span>Lista</span>
				{/if}
			</button>

			<button
				type="button"
				onclick={handleCopyAll}
				disabled={filteredSubdomains.length === 0}
				aria-disabled={filteredSubdomains.length === 0}
				class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center gap-1.5 rounded-lg border border-[rgba(255,255,255,0.36)] bg-obsidian-900 px-3.5 py-2 text-xs font-medium text-ink-primary transition-colors hover:border-[rgba(255,255,255,0.58)] hover:bg-obsidian-800 disabled:opacity-50"
			>
				{#if copyAllStatus === 'copied'}
					<Check class="h-4 w-4 shrink-0 text-status-ok" aria-hidden="true" />
					<span>Copiado</span>
				{:else if copyAllStatus === 'error'}
					<span>Portapapeles bloqueado</span>
				{:else}
					<Copy class="h-4 w-4 shrink-0" aria-hidden="true" />
					<span>Copiar todos</span>
				{/if}
			</button>
		</div>
	</div>

	{#if uniqueSubdomains.length > 0}
		<div
			class="flex flex-wrap items-center gap-1.5"
			role="group"
			aria-label="Filtrar por rol de subdominio"
		>
			<button
				type="button"
				onclick={() => (selectedRole = 'all')}
				aria-pressed={selectedRole === 'all'}
				class="relative z-0 inline-flex min-h-[44px] min-w-[44px] items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors {selectedRole ===
				'all'
					? 'border-[rgba(255,255,255,0.36)] text-ink-primary'
					: 'border-transparent bg-transparent text-ink-muted hover:bg-obsidian-800/40 hover:text-ink-primary'}"
			>
				{#if selectedRole === 'all'}
					<span
						in:receiveFacet={{ key: 'subdomain-facet-pill' }}
						out:sendFacet={{ key: 'subdomain-facet-pill' }}
						aria-hidden="true"
						class="pointer-events-none absolute inset-0 -z-10 rounded-md bg-obsidian-800"
					></span>
				{/if}
				<span>Todos</span>
				<span class="font-mono text-[11px] tabular-nums {selectedRole === 'all' ? 'text-ink-secondary' : 'text-ink-muted'}">
					{uniqueSubdomains.length}
				</span>
			</button>

			{#each availableFacets as role (role)}
				{@const meta = SUBDOMAIN_ROLE_META[role]}
				<button
					type="button"
					onclick={() => (selectedRole = role)}
					aria-pressed={selectedRole === role}
					class="relative z-0 inline-flex min-h-[44px] min-w-[44px] items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors {selectedRole ===
					role
						? 'border-[rgba(255,255,255,0.36)] text-ink-primary'
						: 'border-transparent bg-transparent text-ink-muted hover:bg-obsidian-800/40 hover:text-ink-primary'}"
				>
					{#if selectedRole === role}
						<span
							in:receiveFacet={{ key: 'subdomain-facet-pill' }}
							out:sendFacet={{ key: 'subdomain-facet-pill' }}
							aria-hidden="true"
							class="pointer-events-none absolute inset-0 -z-10 rounded-md bg-obsidian-800"
						></span>
					{/if}
					<span>{meta.label}</span>
					<span class="font-mono text-[11px] tabular-nums {selectedRole === role ? 'text-ink-secondary' : 'text-ink-muted'}">
						{roleCounts[role]}
					</span>
				</button>
			{/each}
		</div>
	{/if}

	<p class="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-muted">
		<span>
			Mostrando <strong class="font-mono tabular-nums text-ink-secondary">{filteredSubdomains.length}</strong> de{' '}
			<strong class="font-mono tabular-nums text-ink-secondary">{uniqueSubdomains.length}</strong> subdominios únicos
		</span>
		<span class="font-mono tabular-nums">Total crt.sh: {safeCrtTotal}</span>
	</p>

	{#if uniqueSubdomains.length === 0}
		<p class="rounded-lg border border-white/[0.08] bg-obsidian-900 p-4 text-sm text-ink-secondary">
			No se registraron subdominios públicos en certificados de transparencia para este dominio.
		</p>
	{:else if filteredItems.length === 0}
		<p class="rounded-lg border border-white/[0.08] bg-obsidian-900 p-4 text-sm text-ink-secondary">
			No se encontraron subdominios que coincidan con el filtro.
		</p>
	{:else if viewMode === 'topology'}
		{#await import('#lib/components/SubdomainTopology.svelte')}
			<div class="flex h-[440px] items-center justify-center rounded-lg border border-white/[0.08] bg-obsidian-950 text-xs text-ink-muted">
				Cargando mapa de red...
			</div>
		{:then mod}
			{@const Topology = mod.default}
			<Topology crt={topologyCrt} {domain} onCopySubdomain={handleTopologyCopy} />
		{/await}
	{:else}
		<ul
			use:autoAnimate={{ duration: 180, animations: { remove: false } }}
			class="divide-y divide-white/[0.06] rounded-lg border border-white/[0.08] bg-obsidian-900"
		>
			{#each filteredItems as item (item.host)}
				{@const meta = SUBDOMAIN_ROLE_META[item.role]}
				<li class="flex items-center justify-between gap-3 px-4 py-2 transition-colors hover:bg-obsidian-800/50">
					<span class="min-w-0 font-mono text-sm text-ink-primary break-all">{item.host}</span>

					<div class="flex shrink-0 items-center gap-2">
						<span class="rounded border px-2 py-0.5 text-[11px] font-medium {meta.badgeClass}">
							{meta.label}
						</span>
						<button
							type="button"
							onclick={() => handleCopySingle(item.host)}
							aria-label={`Copiar subdominio ${item.host}`}
							class="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center rounded-md border border-transparent bg-transparent text-ink-muted transition-colors hover:bg-obsidian-800 hover:text-ink-primary"
						>
							{#if copiedRow === item.host}
								<Check class="h-4 w-4 text-status-ok" aria-hidden="true" />
							{:else}
								<Copy class="h-4 w-4" aria-hidden="true" />
							{/if}
						</button>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</div>
