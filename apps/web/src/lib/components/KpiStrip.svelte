<script lang="ts">
	import NumberFlow from '@number-flow/svelte';
	import type { RiskLevel, ScanReport } from '#lib/types.ts';

	interface Props {
		report: ScanReport;
	}

	let { report }: Props = $props();

	const RISK_META: Record<RiskLevel, { label: string; badgeClass: string }> = {
		low: {
			label: 'Bajo',
			badgeClass: 'border-[rgba(52,211,153,0.4)] bg-[rgba(16,185,129,0.14)] text-status-ok'
		},
		medium: {
			label: 'Medio',
			badgeClass: 'border-[rgba(251,191,36,0.4)] bg-[rgba(245,158,11,0.14)] text-status-warn'
		},
		high: {
			label: 'Alto',
			badgeClass: 'border-[rgba(251,146,60,0.4)] bg-[rgba(249,115,22,0.14)] text-status-high'
		},
		critical: {
			label: 'Crítico',
			badgeClass: 'border-[rgba(248,113,113,0.4)] bg-[rgba(244,63,94,0.14)] text-status-danger'
		}
	};

	const SPF_LABELS: Record<ScanReport['dns']['spf']['policy'], string> = {
		strict: 'Estricto (-all)',
		softfail: 'Softfail (~all)',
		neutral: 'Neutral (?all)',
		permissive: 'Permisivo (+all)',
		missing: 'Ausente'
	};

	const DMARC_LABELS: Record<ScanReport['dns']['dmarc']['policy'], string> = {
		reject: 'Rechazo (p=reject)',
		quarantine: 'Cuarentena (p=quarantine)',
		none: 'Monitoreo (p=none)',
		missing: 'Ausente'
	};

	let safeScore = $derived(
		Number.isFinite(report.riskScore)
			? Math.min(100, Math.max(0, Math.round(report.riskScore)))
			: 0
	);

	let riskMeta = $derived(RISK_META[report.riskLevel] ?? RISK_META.medium);

	let subdomainTotal = $derived(
		Number.isFinite(report.crt.total)
			? Math.max(0, Math.trunc(report.crt.total))
			: report.crt.subdomains.length
	);

	let antiSpoofingSummary = $derived.by(() => {
		const spfStrong = report.dns.spf.policy === 'strict';
		const dmarcStrong =
			report.dns.dmarc.policy === 'reject' || report.dns.dmarc.policy === 'quarantine';
		const hasAny = report.dns.spf.present || report.dns.dmarc.present;

		if (spfStrong && dmarcStrong) {
			return {
				label: 'Protegido',
				badgeClass: 'border-[rgba(52,211,153,0.4)] bg-[rgba(16,185,129,0.14)] text-status-ok'
			};
		}
		if (hasAny) {
			return {
				label: 'Parcial',
				badgeClass: 'border-[rgba(251,191,36,0.4)] bg-[rgba(245,158,11,0.14)] text-status-warn'
			};
		}
		return {
			label: 'Sin protección',
			badgeClass: 'border-[rgba(248,113,113,0.4)] bg-[rgba(244,63,94,0.14)] text-status-danger'
		};
	});

	let spfTextClass = $derived(
		report.dns.spf.policy === 'strict'
			? 'text-status-ok'
			: report.dns.spf.present
				? 'text-status-warn'
				: 'text-status-danger'
	);

	let dmarcTextClass = $derived(
		report.dns.dmarc.policy === 'reject' || report.dns.dmarc.policy === 'quarantine'
			? 'text-status-ok'
			: report.dns.dmarc.present
				? 'text-status-warn'
				: 'text-status-danger'
	);

	let safeStatusCode = $derived(
		report.http.statusCode !== null && Number.isFinite(report.http.statusCode)
			? Math.trunc(report.http.statusCode)
			: null
	);

	let missingNum = $derived(
		Number.isFinite(report.http.missingCount)
			? Math.max(0, Math.trunc(report.http.missingCount))
			: 0
	);
</script>

<section
	aria-label="Indicadores clave de exposición"
	class="rounded-lg border border-white/[0.08] bg-obsidian-900"
>
	<div class="grid grid-cols-1 divide-y divide-white/[0.08] md:grid-cols-2 md:divide-x md:divide-y-0 lg:grid-cols-4">
		<article class="min-w-0 p-4">
			<header class="flex items-center justify-between gap-2">
				<h2 class="text-xs font-medium uppercase tracking-wider text-ink-muted">
					Índice de Exposición
				</h2>
				<span class="shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-medium {riskMeta.badgeClass}">
					{riskMeta.label}
				</span>
			</header>

			<p class="mt-2.5 flex items-baseline gap-1.5 font-mono text-2xl font-semibold tracking-tight tabular-nums text-ink-primary">
				<span aria-hidden="true">
					<NumberFlow value={safeScore} respectMotionPreference={true} />
				</span>
				<span class="sr-only">{safeScore}</span>
				<span class="text-sm font-normal text-ink-muted">/ 100</span>
			</p>

			<p class="mt-2 break-all font-mono text-xs text-ink-muted">
				{report.domain}
			</p>
		</article>

		<article class="min-w-0 p-4">
			<header class="flex items-center justify-between gap-2">
				<h2 class="text-xs font-medium uppercase tracking-wider text-ink-muted">
					Subdominios Únicos
				</h2>
			</header>

			<p class="mt-2.5 font-mono text-2xl font-semibold tracking-tight tabular-nums text-ink-primary">
				<span aria-hidden="true">
					<NumberFlow value={subdomainTotal} respectMotionPreference={true} />
				</span>
				<span class="sr-only">{subdomainTotal}</span>
			</p>

			<p class="mt-2 text-xs text-ink-muted">
				Registros en crt.sh
			</p>
		</article>

		<article class="min-w-0 p-4">
			<header class="flex items-center justify-between gap-2">
				<h2 class="text-xs font-medium uppercase tracking-wider text-ink-muted">
					Anti-Spoofing
				</h2>
				<span class="shrink-0 rounded-full border px-2 py-0.5 text-[11px] font-medium {antiSpoofingSummary.badgeClass}">
					{antiSpoofingSummary.label}
				</span>
			</header>

			<ul class="mt-2.5 space-y-1 text-xs">
				<li class="flex flex-wrap items-baseline justify-between gap-x-2">
					<span class="font-mono text-ink-muted">SPF:</span>
					<span class="font-mono font-medium {spfTextClass}">
						{SPF_LABELS[report.dns.spf.policy] ?? 'Ausente'}
					</span>
				</li>
				<li class="flex flex-wrap items-baseline justify-between gap-x-2">
					<span class="font-mono text-ink-muted">DMARC:</span>
					<span class="font-mono font-medium {dmarcTextClass}">
						{DMARC_LABELS[report.dns.dmarc.policy] ?? 'Ausente'}
					</span>
				</li>
			</ul>
		</article>

		<article class="min-w-0 p-4">
			<header class="flex items-center justify-between gap-2">
				<h2 class="text-xs font-medium uppercase tracking-wider text-ink-muted">
					Cabeceras Faltantes
				</h2>
			</header>

			{#if safeStatusCode === null}
				<p class="mt-2.5 font-mono text-2xl font-semibold tracking-tight text-status-danger">
					Inaccesible
				</p>
			{:else}
				<p
					class="mt-2.5 font-mono text-2xl font-semibold tracking-tight tabular-nums {missingNum > 0
						? 'text-status-warn'
						: 'text-status-ok'}"
				>
					<span aria-hidden="true">
						<NumberFlow value={missingNum} respectMotionPreference={true} />
					</span>
					<span class="sr-only">{missingNum}</span>
				</p>
			{/if}

			<p class="mt-2 text-xs text-ink-muted">
				{safeStatusCode === null ? 'Sin respuesta HTTP' : `HTTP ${safeStatusCode} evaluado`}
			</p>
		</article>
	</div>
</section>
