<script lang="ts">
	import { onDestroy } from 'svelte';
	import Check from 'lucide-svelte/icons/check';
	import Copy from 'lucide-svelte/icons/copy';
	import { toast } from 'svelte-sonner';
	import type { DnsScanResult } from '#lib/types.ts';

	interface Props {
		dns: DnsScanResult;
	}

	let { dns }: Props = $props();

	const SPF_POLICY_LABELS: Record<DnsScanResult['spf']['policy'], string> = {
		strict: 'Estricto (-all)',
		softfail: 'Softfail (~all)',
		neutral: 'Neutral (?all)',
		permissive: 'Permisivo (+all)',
		missing: 'Ausente'
	};

	const DMARC_POLICY_LABELS: Record<DnsScanResult['dmarc']['policy'], string> = {
		reject: 'Rechazo (p=reject)',
		quarantine: 'Cuarentena (p=quarantine)',
		none: 'Monitoreo (p=none)',
		missing: 'Ausente'
	};

	interface PostureTone {
		dotClass: string;
		textClass: string;
	}

	let spfTone = $derived.by((): PostureTone => {
		if (dns.spf.policy === 'strict') {
			return { dotClass: 'bg-emerald-400', textClass: 'text-emerald-300' };
		}
		if (dns.spf.present) {
			return { dotClass: 'bg-amber-400', textClass: 'text-amber-300' };
		}
		return { dotClass: 'bg-rose-400', textClass: 'text-rose-300' };
	});

	let dmarcTone = $derived.by((): PostureTone => {
		if (dns.dmarc.policy === 'reject' || dns.dmarc.policy === 'quarantine') {
			return { dotClass: 'bg-emerald-400', textClass: 'text-emerald-300' };
		}
		if (dns.dmarc.present) {
			return { dotClass: 'bg-amber-400', textClass: 'text-amber-300' };
		}
		return { dotClass: 'bg-rose-400', textClass: 'text-rose-300' };
	});

	let uniqueA = $derived(Array.from(new Set(dns.a)));
	let uniqueAaaa = $derived(Array.from(new Set(dns.aaaa)));
	let uniqueNs = $derived(Array.from(new Set(dns.ns)));
	let uniqueTxt = $derived(Array.from(new Set(dns.txt)));

	let copiedKey = $state<string | null>(null);
	let copyTimeoutId: ReturnType<typeof setTimeout> | null = null;

	onDestroy(() => {
		if (copyTimeoutId) clearTimeout(copyTimeoutId);
	});

	async function copyText(key: string, value: string | null, label: string) {
		if (!value || value.trim().length === 0) return;

		if (copyTimeoutId) {
			clearTimeout(copyTimeoutId);
			copyTimeoutId = null;
		}

		try {
			if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
				toast.error('Portapapeles no disponible en este navegador.');
				return;
			}
			await navigator.clipboard.writeText(value);
			copiedKey = key;
			toast.success(`${label} copiado al portapapeles`);
		} catch {
			toast.error('No se pudo copiar al portapapeles.');
			return;
		}

		copyTimeoutId = setTimeout(() => {
			copiedKey = null;
			copyTimeoutId = null;
		}, 2000);
	}
</script>

<div class="space-y-5">
	<div class="grid grid-cols-1 divide-y divide-white/[0.08] rounded-lg border border-white/[0.08] bg-obsidian-900 md:grid-cols-2 md:divide-x md:divide-y-0">
		<article class="flex min-w-0 flex-col justify-between gap-4 p-5">
			<div class="space-y-2.5">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-sm font-medium text-ink-primary">Diagnóstico SPF</h3>
					<div class="flex flex-wrap items-center gap-2 text-xs">
						<span class="inline-flex items-center gap-1.5 font-medium {spfTone.textClass}">
							<span class="h-2 w-2 rounded-full {spfTone.dotClass}" aria-hidden="true"></span>
							<span>{dns.spf.present ? 'Presente' : 'Ausente'}</span>
						</span>
						<span class="font-mono text-ink-muted">
							{SPF_POLICY_LABELS[dns.spf.policy]}
						</span>
					</div>
				</div>

				<p class="text-sm leading-relaxed text-ink-secondary">
					{dns.spf.detail}
				</p>
			</div>

			<div class="flex min-w-0 items-center justify-between gap-2 rounded-md border border-white/[0.06] bg-obsidian-950 px-3 py-2">
				<code class="min-w-0 break-all font-mono text-xs text-ink-primary">
					{dns.spf.record ?? 'No configurado'}
				</code>
				{#if dns.spf.record}
					<button
						type="button"
						onclick={() => copyText('spf', dns.spf.record, 'Registro SPF')}
						class="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center gap-1.5 rounded-md border border-white/35 bg-transparent px-3 text-xs font-medium text-ink-primary transition-colors hover:border-white/60 hover:bg-white/[0.04]"
					>
						{#if copiedKey === 'spf'}
							<Check class="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
							<span>Copiado</span>
						{:else}
							<Copy class="h-3.5 w-3.5" aria-hidden="true" />
							<span>Copiar</span>
						{/if}
					</button>
				{/if}
			</div>
		</article>

		<article class="flex min-w-0 flex-col justify-between gap-4 p-5">
			<div class="space-y-2.5">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<h3 class="text-sm font-medium text-ink-primary">Diagnóstico DMARC</h3>
					<div class="flex flex-wrap items-center gap-2 text-xs">
						<span class="inline-flex items-center gap-1.5 font-medium {dmarcTone.textClass}">
							<span class="h-2 w-2 rounded-full {dmarcTone.dotClass}" aria-hidden="true"></span>
							<span>{dns.dmarc.present ? 'Presente' : 'Ausente'}</span>
						</span>
						<span class="font-mono text-ink-muted">
							{DMARC_POLICY_LABELS[dns.dmarc.policy]}
						</span>
					</div>
				</div>

				<p class="text-sm leading-relaxed text-ink-secondary">
					{dns.dmarc.detail}
				</p>
			</div>

			<div class="flex min-w-0 items-center justify-between gap-2 rounded-md border border-white/[0.06] bg-obsidian-950 px-3 py-2">
				<code class="min-w-0 break-all font-mono text-xs text-ink-primary">
					{dns.dmarc.record ?? 'No configurado'}
				</code>
				{#if dns.dmarc.record}
					<button
						type="button"
						onclick={() => copyText('dmarc', dns.dmarc.record, 'Registro DMARC')}
						class="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center gap-1.5 rounded-md border border-white/35 bg-transparent px-3 text-xs font-medium text-ink-primary transition-colors hover:border-white/60 hover:bg-white/[0.04]"
					>
						{#if copiedKey === 'dmarc'}
							<Check class="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
							<span>Copiado</span>
						{:else}
							<Copy class="h-3.5 w-3.5" aria-hidden="true" />
							<span>Copiar</span>
						{/if}
					</button>
				{/if}
			</div>
		</article>
	</div>

	<div class="divide-y divide-white/[0.06] rounded-lg border border-white/[0.08] bg-obsidian-900">
		<div class="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-start sm:gap-4">
			<div class="flex w-24 shrink-0 items-center gap-2 sm:min-h-[44px]">
				<span class="font-mono text-xs font-semibold text-ink-primary">A</span>
				<span class="font-mono text-xs tabular-nums text-ink-muted">{uniqueA.length}</span>
			</div>
			<div class="min-w-0 flex-1">
				{#if uniqueA.length === 0}
					<p class="py-2.5 text-xs text-ink-muted">Sin registros</p>
				{:else}
					<ul class="divide-y divide-white/[0.04]">
						{#each uniqueA as record (record)}
							{@const key = `a-${record}`}
							<li>
								<button
									type="button"
									onclick={() => copyText(key, record, 'Registro A')}
									aria-label={`Copiar registro A ${record}`}
									class="flex min-h-[44px] min-w-[44px] w-full items-center justify-between gap-3 rounded-md px-2 py-2 text-left transition-colors hover:bg-white/[0.03]"
								>
									<span class="min-w-0 break-all font-mono text-xs text-ink-primary">{record}</span>
									<span class="inline-flex shrink-0 items-center gap-1.5 text-xs text-ink-muted">
										{#if copiedKey === key}
											<Check class="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
											<span class="text-emerald-300">Copiado</span>
										{:else}
											<Copy class="h-3.5 w-3.5" aria-hidden="true" />
											<span>Copiar</span>
										{/if}
									</span>
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		</div>

		<div class="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-start sm:gap-4">
			<div class="flex w-24 shrink-0 items-center gap-2 sm:min-h-[44px]">
				<span class="font-mono text-xs font-semibold text-ink-primary">AAAA</span>
				<span class="font-mono text-xs tabular-nums text-ink-muted">{uniqueAaaa.length}</span>
			</div>
			<div class="min-w-0 flex-1">
				{#if uniqueAaaa.length === 0}
					<p class="py-2.5 text-xs text-ink-muted">Sin registros</p>
				{:else}
					<ul class="divide-y divide-white/[0.04]">
						{#each uniqueAaaa as record (record)}
							{@const key = `aaaa-${record}`}
							<li>
								<button
									type="button"
									onclick={() => copyText(key, record, 'Registro AAAA')}
									aria-label={`Copiar registro AAAA ${record}`}
									class="flex min-h-[44px] min-w-[44px] w-full items-center justify-between gap-3 rounded-md px-2 py-2 text-left transition-colors hover:bg-white/[0.03]"
								>
									<span class="min-w-0 break-all font-mono text-xs text-ink-primary">{record}</span>
									<span class="inline-flex shrink-0 items-center gap-1.5 text-xs text-ink-muted">
										{#if copiedKey === key}
											<Check class="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
											<span class="text-emerald-300">Copiado</span>
										{:else}
											<Copy class="h-3.5 w-3.5" aria-hidden="true" />
											<span>Copiar</span>
										{/if}
									</span>
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		</div>

		<div class="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-start sm:gap-4">
			<div class="flex w-24 shrink-0 items-center gap-2 sm:min-h-[44px]">
				<span class="font-mono text-xs font-semibold text-ink-primary">MX</span>
				<span class="font-mono text-xs tabular-nums text-ink-muted">{dns.mx.length}</span>
			</div>
			<div class="min-w-0 flex-1">
				{#if dns.mx.length === 0}
					<p class="py-2.5 text-xs text-ink-muted">Sin registros</p>
				{:else}
					<ul class="divide-y divide-white/[0.04]">
						{#each dns.mx as entry, index (`${index}-${entry.priority}-${entry.exchange}`)}
							{@const key = `mx-${index}-${entry.exchange}`}
							<li>
								<button
									type="button"
									onclick={() => copyText(key, entry.exchange, 'Servidor MX')}
									aria-label={`Copiar servidor MX ${entry.exchange}`}
									class="flex min-h-[44px] min-w-[44px] w-full flex-wrap items-center justify-between gap-3 rounded-md px-2 py-2 text-left transition-colors hover:bg-white/[0.03]"
								>
									<div class="flex min-w-0 flex-1 flex-wrap items-center gap-2">
										<span class="break-all font-mono text-xs text-ink-primary">{entry.exchange}</span>
										<span class="shrink-0 rounded-full border border-white/[0.08] bg-obsidian-950 px-2 py-0.5 font-mono text-[11px] text-ink-secondary">
											Prioridad {entry.priority}
										</span>
									</div>
									<span class="inline-flex shrink-0 items-center gap-1.5 text-xs text-ink-muted">
										{#if copiedKey === key}
											<Check class="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
											<span class="text-emerald-300">Copiado</span>
										{:else}
											<Copy class="h-3.5 w-3.5" aria-hidden="true" />
											<span>Copiar</span>
										{/if}
									</span>
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		</div>

		<div class="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-start sm:gap-4">
			<div class="flex w-24 shrink-0 items-center gap-2 sm:min-h-[44px]">
				<span class="font-mono text-xs font-semibold text-ink-primary">NS</span>
				<span class="font-mono text-xs tabular-nums text-ink-muted">{uniqueNs.length}</span>
			</div>
			<div class="min-w-0 flex-1">
				{#if uniqueNs.length === 0}
					<p class="py-2.5 text-xs text-ink-muted">Sin registros</p>
				{:else}
					<ul class="divide-y divide-white/[0.04]">
						{#each uniqueNs as record (record)}
							{@const key = `ns-${record}`}
							<li>
								<button
									type="button"
									onclick={() => copyText(key, record, 'Servidor NS')}
									aria-label={`Copiar registro NS ${record}`}
									class="flex min-h-[44px] min-w-[44px] w-full items-center justify-between gap-3 rounded-md px-2 py-2 text-left transition-colors hover:bg-white/[0.03]"
								>
									<span class="min-w-0 break-all font-mono text-xs text-ink-primary">{record}</span>
									<span class="inline-flex shrink-0 items-center gap-1.5 text-xs text-ink-muted">
										{#if copiedKey === key}
											<Check class="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
											<span class="text-emerald-300">Copiado</span>
										{:else}
											<Copy class="h-3.5 w-3.5" aria-hidden="true" />
											<span>Copiar</span>
										{/if}
									</span>
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		</div>

		<div class="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-start sm:gap-4">
			<div class="flex w-24 shrink-0 items-center gap-2 sm:min-h-[44px]">
				<span class="font-mono text-xs font-semibold text-ink-primary">TXT</span>
				<span class="font-mono text-xs tabular-nums text-ink-muted">{uniqueTxt.length}</span>
			</div>
			<div class="min-w-0 flex-1">
				{#if uniqueTxt.length === 0}
					<p class="py-2.5 text-xs text-ink-muted">Sin registros</p>
				{:else}
					<ul class="divide-y divide-white/[0.04]">
						{#each uniqueTxt as record (record)}
							{@const key = `txt-${record}`}
							<li>
								<button
									type="button"
									onclick={() => copyText(key, record, 'Registro TXT')}
									aria-label={`Copiar registro TXT ${record}`}
									class="flex min-h-[44px] min-w-[44px] w-full items-start justify-between gap-3 rounded-md px-2 py-2.5 text-left transition-colors hover:bg-white/[0.03]"
								>
									<span class="min-w-0 break-all font-mono text-xs leading-relaxed text-ink-primary">
										{record}
									</span>
									<span class="inline-flex shrink-0 items-center gap-1.5 pt-0.5 text-xs text-ink-muted">
										{#if copiedKey === key}
											<Check class="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
											<span class="text-emerald-300">Copiado</span>
										{:else}
											<Copy class="h-3.5 w-3.5" aria-hidden="true" />
											<span>Copiar</span>
										{/if}
									</span>
								</button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		</div>
	</div>
</div>
