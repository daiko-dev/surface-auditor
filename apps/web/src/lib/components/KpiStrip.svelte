<script lang="ts">
	import type { RiskLevel, ScanReport } from '#lib/types.ts';

	interface Props {
		report: ScanReport;
	}

	let { report }: Props = $props();

	const RISK_META: Record<RiskLevel, { label: string; toneClass: string }> = {
		low: { label: 'Bajo', toneClass: 'text-status-ok border-status-ok/50' },
		medium: { label: 'Medio', toneClass: 'text-amber-400 border-amber-400/50' },
		high: { label: 'Alto', toneClass: 'text-amber-400 border-amber-500/70' },
		critical: { label: 'Crítico', toneClass: 'text-status-danger border-status-danger/60' }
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
		Number.isFinite(report.riskScore) ? Math.min(100, Math.max(0, Math.round(report.riskScore))) : 0
	);

	let riskMeta = $derived(RISK_META[report.riskLevel] ?? RISK_META.medium);

	let subdomainTotal = $derived(
		Number.isFinite(report.crt.total) ? Math.max(0, Math.trunc(report.crt.total)) : report.crt.subdomains.length
	);

	let antiSpoofingSummary = $derived.by(() => {
		const spfStrong = report.dns.spf.policy === 'strict';
		const dmarcStrong = report.dns.dmarc.policy === 'reject' || report.dns.dmarc.policy === 'quarantine';
		const hasAny = report.dns.spf.present || report.dns.dmarc.present;

		if (spfStrong && dmarcStrong) {
			return { label: 'Protegido', toneClass: 'text-status-ok' };
		}
		if (hasAny) {
			return { label: 'Parcial', toneClass: 'text-amber-400' };
		}
		return { label: 'Sin protección', toneClass: 'text-status-danger' };
	});

	let missingHeadersDisplay = $derived.by(() => {
		if (report.http.statusCode === null) {
			return 'Inaccesible';
		}
		return Number.isFinite(report.http.missingCount)
			? String(Math.max(0, Math.trunc(report.http.missingCount)))
			: '0';
	});
</script>

<section aria-label="Indicadores clave de exposición">
	<div class="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-[1.35fr_1fr_1fr_1fr]">
		<article class="min-w-0 rounded border border-border-subtle/70 bg-obsidian-900 p-4">
			<h2 class="flex items-start justify-between gap-2">
				<span class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">
					Índice de Exposición
				</span>
				<span
					class="rounded border px-2 py-0.5 text-xs font-semibold {riskMeta.toneClass}"
				>
					{riskMeta.label}
				</span>
			</h2>
			<p class="mt-3 flex items-baseline gap-2">
				<span class="font-mono text-3xl font-semibold text-ink-primary">{safeScore}</span>
				<span class="font-mono text-sm text-ink-muted">/ 100</span>
			</p>
			<p class="mt-2 break-all text-xs text-ink-muted">
				Objetivo: <span class="font-mono text-ink-secondary">{report.domain}</span>
			</p>
		</article>

		<article class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-900 p-4">
			<h2 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">
				Subdominios Únicos
			</h2>
			<p class="mt-3 font-mono text-3xl font-semibold text-ink-primary">
				{subdomainTotal}
			</p>
			<p class="mt-2 text-xs text-ink-muted">
				Registros observados en crt.sh
			</p>
		</article>

		<article class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-900 p-4">
			<h2 class="flex items-start justify-between gap-2">
				<span class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">
					Anti-Spoofing
				</span>
				<span class="text-xs font-semibold {antiSpoofingSummary.toneClass}">
					{antiSpoofingSummary.label}
				</span>
			</h2>
			<dl class="mt-3 space-y-1.5 text-xs">
				<div class="flex items-baseline justify-between gap-2">
					<dt class="font-mono text-ink-muted">SPF</dt>
					<dd
						class="text-right font-medium {report.dns.spf.policy === 'strict'
							? 'text-status-ok'
							: report.dns.spf.present
								? 'text-amber-400'
								: 'text-status-danger'}"
					>
						{SPF_LABELS[report.dns.spf.policy]}
					</dd>
				</div>
				<div class="flex items-baseline justify-between gap-2">
					<dt class="font-mono text-ink-muted">DMARC</dt>
					<dd
						class="text-right font-medium {report.dns.dmarc.policy === 'reject' ||
						report.dns.dmarc.policy === 'quarantine'
							? 'text-status-ok'
							: report.dns.dmarc.present
								? 'text-amber-400'
								: 'text-status-danger'}"
					>
						{DMARC_LABELS[report.dns.dmarc.policy]}
					</dd>
				</div>
			</dl>
		</article>

		<article class="min-w-0 rounded border border-border-subtle/60 bg-obsidian-900 p-4">
			<h2 class="text-xs font-semibold uppercase tracking-wider text-ink-secondary">
				Cabeceras Faltantes
			</h2>
			<p
				class="mt-3 font-mono text-2xl font-semibold sm:text-3xl {report.http.statusCode === null
					? 'text-status-danger'
					: report.http.missingCount > 0
						? 'text-amber-400'
						: 'text-status-ok'}"
			>
				{missingHeadersDisplay}
			</p>
			<p class="mt-2 text-xs text-ink-muted">
				{report.http.statusCode === null
					? 'Sin respuesta HTTP en el destino'
					: `HTTP ${report.http.statusCode} evaluado`}
			</p>
		</article>
	</div>
</section>
