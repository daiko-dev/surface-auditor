<script lang="ts">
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

	let spfTone = $derived(
		dns.spf.policy === 'strict'
			? 'text-status-ok border-status-ok/50'
			: dns.spf.present
				? 'text-amber-400 border-amber-400/50'
				: 'text-status-danger border-status-danger/60'
	);

	let dmarcTone = $derived(
		dns.dmarc.policy === 'reject' || dns.dmarc.policy === 'quarantine'
			? 'text-status-ok border-status-ok/50'
			: dns.dmarc.present
				? 'text-amber-400 border-amber-400/50'
				: 'text-status-danger border-status-danger/60'
	);

	let uniqueA = $derived(Array.from(new Set(dns.a)));
	let uniqueAaaa = $derived(Array.from(new Set(dns.aaaa)));
	let uniqueNs = $derived(Array.from(new Set(dns.ns)));
	let uniqueTxt = $derived(Array.from(new Set(dns.txt)));
</script>

<div class="space-y-6">
	<div class="grid grid-cols-1 gap-4 md:grid-cols-2">
		<article class="min-w-0 rounded border border-border-subtle/70 bg-obsidian-800 p-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<h3 class="text-sm font-semibold text-ink-primary">Diagnóstico SPF</h3>
				<div class="flex flex-wrap items-center gap-2">
					<span class="rounded border px-2 py-0.5 text-xs font-semibold {spfTone}">
						{dns.spf.present ? 'Presente' : 'Ausente'}
					</span>
					<span class="font-mono text-xs text-ink-secondary">
						{SPF_POLICY_LABELS[dns.spf.policy]}
					</span>
				</div>
			</div>

			<p class="mt-3 text-sm leading-relaxed text-ink-secondary">
				{dns.spf.detail}
			</p>

			<div class="mt-3 rounded border border-border-subtle/50 bg-obsidian-950 p-3">
				<span class="mb-1 block text-xs uppercase tracking-wider text-ink-muted">Registro</span>
				<code class="block break-all font-mono text-xs text-ink-primary">
					{dns.spf.record ?? 'No configurado'}
				</code>
			</div>
		</article>

		<article class="min-w-0 rounded border border-border-subtle/70 bg-obsidian-800 p-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<h3 class="text-sm font-semibold text-ink-primary">Diagnóstico DMARC</h3>
				<div class="flex flex-wrap items-center gap-2">
					<span class="rounded border px-2 py-0.5 text-xs font-semibold {dmarcTone}">
						{dns.dmarc.present ? 'Presente' : 'Ausente'}
					</span>
					<span class="font-mono text-xs text-ink-secondary">
						{DMARC_POLICY_LABELS[dns.dmarc.policy]}
					</span>
				</div>
			</div>

			<p class="mt-3 text-sm leading-relaxed text-ink-secondary">
				{dns.dmarc.detail}
			</p>

			<div class="mt-3 rounded border border-border-subtle/50 bg-obsidian-950 p-3">
				<span class="mb-1 block text-xs uppercase tracking-wider text-ink-muted">Registro</span>
				<code class="block break-all font-mono text-xs text-ink-primary">
					{dns.dmarc.record ?? 'No configurado'}
				</code>
			</div>
		</article>
	</div>

	<div class="grid grid-cols-1 gap-4 md:grid-cols-2">
		<section class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-4">
			<h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">Registros A</h3>
			{#if uniqueA.length === 0}
				<p class="mt-2.5 text-sm text-ink-muted">Sin registros A</p>
			{:else}
				<ul class="mt-2.5 space-y-1.5">
					{#each uniqueA as record (record)}
						<li class="break-all rounded bg-obsidian-950 px-3 py-2 font-mono text-xs text-ink-primary">
							{record}
						</li>
					{/each}
				</ul>
			{/if}
		</section>

		<section class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-4">
			<h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">Registros AAAA</h3>
			{#if uniqueAaaa.length === 0}
				<p class="mt-2.5 text-sm text-ink-muted">Sin registros AAAA</p>
			{:else}
				<ul class="mt-2.5 space-y-1.5">
					{#each uniqueAaaa as record (record)}
						<li class="break-all rounded bg-obsidian-950 px-3 py-2 font-mono text-xs text-ink-primary">
							{record}
						</li>
					{/each}
				</ul>
			{/if}
		</section>

		<section class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-4">
			<h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">Registros MX</h3>
			{#if dns.mx.length === 0}
				<p class="mt-2.5 text-sm text-ink-muted">Sin registros MX</p>
			{:else}
				<ul class="mt-2.5 space-y-1.5">
					{#each dns.mx as entry, index (`${index}-${entry.priority}-${entry.exchange}`)}
						<li class="flex flex-wrap items-baseline justify-between gap-2 rounded bg-obsidian-950 px-3 py-2 font-mono text-xs text-ink-primary">
							<span class="break-all">{entry.exchange}</span>
							<span class="shrink-0 text-amber-400">Prioridad {entry.priority}</span>
						</li>
					{/each}
				</ul>
			{/if}
		</section>

		<section class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-4">
			<h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">Registros NS</h3>
			{#if uniqueNs.length === 0}
				<p class="mt-2.5 text-sm text-ink-muted">Sin registros NS</p>
			{:else}
				<ul class="mt-2.5 space-y-1.5">
					{#each uniqueNs as record (record)}
						<li class="break-all rounded bg-obsidian-950 px-3 py-2 font-mono text-xs text-ink-primary">
							{record}
						</li>
					{/each}
				</ul>
			{/if}
		</section>
	</div>

	<section class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-800 p-4">
		<h3 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">Registros TXT</h3>
		{#if uniqueTxt.length === 0}
			<p class="mt-2.5 text-sm text-ink-muted">Sin registros TXT</p>
		{:else}
			<ul class="mt-2.5 space-y-2">
				{#each uniqueTxt as record (record)}
					<li class="break-all rounded bg-obsidian-950 px-3 py-2 font-mono text-xs leading-relaxed text-ink-primary">
						{record}
					</li>
				{/each}
			</ul>
		{/if}
	</section>
</div>
