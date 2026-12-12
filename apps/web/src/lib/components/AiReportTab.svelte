<script lang="ts">
	import { onDestroy } from 'svelte';
	import Check from 'lucide-svelte/icons/check';
	import Copy from 'lucide-svelte/icons/copy';
	import Download from 'lucide-svelte/icons/download';
	import ExternalLink from 'lucide-svelte/icons/external-link';
	import ShieldAlert from 'lucide-svelte/icons/shield-alert';
	import Sparkles from 'lucide-svelte/icons/sparkles';
	import { toast } from 'svelte-sonner';
	import { ApiClientError, runAnalyze } from '#lib/api.ts';
	import { buildMarkdownReport, downloadMarkdownFile, sanitizeReportFilename } from '#lib/export.ts';
	import { parseMarkdownAst, type MarkdownBlock, type MarkdownInline } from '#lib/markdown.ts';
	import type { ScanReport } from '#lib/types.ts';

	interface Props {
		report: ScanReport;
		aiMarkdown: string | null;
		onAiGenerated: (markdown: string) => void;
	}

	let { report, aiMarkdown, onAiGenerated }: Props = $props();

	let isAnalyzing = $state(false);
	let analyzeError = $state<string | null>(null);
	let copyStatus = $state<'idle' | 'copied' | 'error'>('idle');
	let copyTimeoutId: ReturnType<typeof setTimeout> | null = null;

	onDestroy(() => {
		if (copyTimeoutId) clearTimeout(copyTimeoutId);
	});

	let astBlocks = $derived(aiMarkdown ? parseMarkdownAst(aiMarkdown) : []);

	let formattedScanDate = $derived.by(() => {
		const date = new Date(report.scannedAt);
		if (Number.isNaN(date.getTime())) return report.scannedAt;
		return date.toLocaleString('es-ES', { dateStyle: 'medium', timeStyle: 'short' });
	});

	function formatAnalyzeError(err: unknown): string {
		if (err instanceof ApiClientError) {
			if (err.status === 503 || err.code === 'LLM_NOT_CONFIGURED') {
				return 'El análisis con IA no está disponible porque falta configurar LLM_API_KEY en el servidor. Puedes seguir descargando el informe técnico en .md.';
			}
			if (err.status === 429 || err.code === 'RATE_LIMITED') {
				return err.retryAfter
					? `Límite de peticiones alcanzado al generar el análisis IA. Espera ${err.retryAfter} segundos antes de reintentar.`
					: 'Límite de peticiones alcanzado al generar el análisis IA. Espera unos segundos antes de reintentar.';
			}
			if (err.status === 502 || err.status === 504) {
				return 'El proveedor externo de análisis IA devolvió un error o agotó el tiempo de espera. Inténtalo nuevamente.';
			}
			return err.message;
		}
		return 'No se pudo completar el análisis con IA debido a un error inesperado.';
	}

	async function handleGenerateAi() {
		if (isAnalyzing) return;
		isAnalyzing = true;
		analyzeError = null;

		try {
			const response = await runAnalyze(report);
			onAiGenerated(response.markdown);
			toast.success(`Informe IA generado para ${report.domain}`);
		} catch (err) {
			analyzeError = formatAnalyzeError(err);
		} finally {
			isAnalyzing = false;
		}
	}

	async function handleCopyReport() {
		if (!aiMarkdown || aiMarkdown.trim().length === 0) return;

		if (copyTimeoutId) {
			clearTimeout(copyTimeoutId);
			copyTimeoutId = null;
		}

		try {
			if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
				copyStatus = 'error';
				toast.error('Portapapeles bloqueado en este navegador.');
			} else {
				await navigator.clipboard.writeText(aiMarkdown);
				copyStatus = 'copied';
				toast.success('Informe IA copiado al portapapeles');
			}
		} catch {
			copyStatus = 'error';
			toast.error('No se pudo copiar el informe al portapapeles.');
		}

		copyTimeoutId = setTimeout(() => {
			copyStatus = 'idle';
			copyTimeoutId = null;
		}, 2000);
	}

	function handleDownloadMarkdown() {
		const content = buildMarkdownReport(report, aiMarkdown);
		const filename = sanitizeReportFilename(report.domain);
		downloadMarkdownFile(filename, content);
		toast.success(`Descargando ${filename}`);
	}
</script>

{#snippet renderInlines(inlines: MarkdownInline[])}
	{#each inlines as node, index (index)}
		{#if node.type === 'text'}
			{node.value}
		{:else if node.type === 'strong'}
			<strong class="font-semibold text-ink-primary">{@render renderInlines(node.children)}</strong>
		{:else if node.type === 'code'}
			<code class="rounded border border-white/[0.08] bg-obsidian-950 px-1.5 py-0.5 font-mono text-xs text-ink-primary break-all">
				{node.value}
			</code>
		{:else if node.type === 'link'}
			<a
				href={node.href}
				target="_blank"
				rel="noopener noreferrer"
				class="inline-flex min-h-[44px] min-w-[44px] items-center gap-1 text-ink-primary underline decoration-white/40 underline-offset-4 transition-colors hover:decoration-white"
			>
				<span>{node.label}</span>
				<ExternalLink class="h-3.5 w-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
			</a>
		{/if}
	{/each}
{/snippet}

{#snippet renderBlocks(blocks: MarkdownBlock[])}
	{#each blocks as block, index (index)}
		{#if block.type === 'heading'}
			{#if block.level <= 2}
				<h2 class="border-b border-white/[0.08] pt-3 pb-1.5 text-lg font-semibold tracking-tight text-ink-primary">
					{@render renderInlines(block.children)}
				</h2>
			{:else}
				<h3 class="pt-2 text-base font-semibold text-ink-primary">
					{@render renderInlines(block.children)}
				</h3>
			{/if}
		{:else if block.type === 'paragraph'}
			<p class="text-sm leading-relaxed text-ink-secondary">
				{@render renderInlines(block.children)}
			</p>
		{:else if block.type === 'list'}
			{#if block.ordered}
				<ol class="list-decimal space-y-2 pl-5 text-sm leading-relaxed text-ink-secondary marker:font-mono marker:text-ink-muted">
					{#each block.items as item, itemIdx (itemIdx)}
						<li class="pl-1">{@render renderInlines(item)}</li>
					{/each}
				</ol>
			{:else}
				<ul class="list-disc space-y-2 pl-5 text-sm leading-relaxed text-ink-secondary marker:text-ink-muted">
					{#each block.items as item, itemIdx (itemIdx)}
						<li class="pl-1">{@render renderInlines(item)}</li>
					{/each}
				</ul>
			{/if}
		{:else if block.type === 'code'}
			<div class="overflow-hidden rounded-lg border border-white/[0.08] bg-obsidian-950">
				{#if block.lang}
					<div class="border-b border-white/[0.06] px-3 py-1.5 font-mono text-[11px] uppercase tracking-wider text-ink-muted">
						{block.lang}
					</div>
				{/if}
				<pre class="overflow-x-auto p-3.5 font-mono text-xs leading-relaxed text-ink-primary"><code>{block.value}</code></pre>
			</div>
		{:else if block.type === 'blockquote'}
			<blockquote class="space-y-2 border-l-2 border-white/30 pl-4 text-ink-secondary">
				{@render renderBlocks(block.children)}
			</blockquote>
		{/if}
	{/each}
{/snippet}

<div class="space-y-5">
	<div class="flex flex-col gap-3 rounded-lg border border-white/[0.08] bg-obsidian-900 p-4 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
		<div class="flex flex-wrap items-center gap-3">
			<button
				type="button"
				onclick={handleGenerateAi}
				disabled={isAnalyzing}
				aria-disabled={isAnalyzing}
				class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center gap-2 rounded-lg bg-[#E5E5E6] px-4 py-2.5 text-sm font-semibold text-[#08090A] transition-colors hover:bg-white disabled:opacity-60"
			>
				<Sparkles class="h-4 w-4 shrink-0" aria-hidden="true" />
				<span>{isAnalyzing ? 'Generando informe...' : 'Generar Informe IA'}</span>
			</button>

			{#if aiMarkdown && aiMarkdown.trim().length > 0}
				<button
					type="button"
					onclick={handleCopyReport}
					class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center gap-2 rounded-lg border border-white/35 bg-transparent px-4 py-2.5 text-sm font-medium text-ink-primary transition-colors hover:border-white/60 hover:bg-white/[0.04]"
				>
					{#if copyStatus === 'copied'}
						<Check class="h-4 w-4 text-emerald-400" aria-hidden="true" />
						<span>Copiado</span>
					{:else if copyStatus === 'error'}
						<span>Portapapeles bloqueado</span>
					{:else}
						<Copy class="h-4 w-4" aria-hidden="true" />
						<span>Copiar reporte</span>
					{/if}
				</button>
			{/if}
		</div>

		<button
			type="button"
			onclick={handleDownloadMarkdown}
			class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center gap-2 rounded-lg border border-white/35 bg-transparent px-4 py-2.5 text-sm font-medium text-ink-primary transition-colors hover:border-white/60 hover:bg-white/[0.04]"
		>
			<Download class="h-4 w-4 shrink-0" aria-hidden="true" />
			<span>Descargar .md</span>
		</button>
	</div>

	{#if isAnalyzing}
		<div
			role="status"
			aria-busy="true"
			class="space-y-4 rounded-lg border border-white/[0.08] bg-obsidian-900 p-6"
		>
			<div class="flex items-center gap-2.5 text-sm text-ink-secondary">
				<Sparkles class="h-4 w-4 shrink-0 animate-pulse text-ink-primary" aria-hidden="true" />
				<span>
					Generando informe técnico para <span class="font-mono font-medium text-ink-primary">{report.domain}</span>.
				</span>
			</div>
			<div class="space-y-3 pt-1" aria-hidden="true">
				<div class="h-5 w-2/5 animate-pulse rounded bg-obsidian-750"></div>
				<div class="h-3.5 w-full animate-pulse rounded bg-obsidian-800"></div>
				<div class="h-3.5 w-11/12 animate-pulse rounded bg-obsidian-800"></div>
				<div class="h-3.5 w-4/5 animate-pulse rounded bg-obsidian-800"></div>
				<div class="mt-4 h-16 w-full animate-pulse rounded-lg border border-white/[0.06] bg-obsidian-950"></div>
				<div class="h-3.5 w-3/4 animate-pulse rounded bg-obsidian-800"></div>
			</div>
		</div>
	{/if}

	{#if analyzeError}
		<div
			role="alert"
			class="flex items-start gap-3 rounded-lg border border-rose-400/50 bg-obsidian-900 p-4 text-sm text-rose-300"
		>
			<ShieldAlert class="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
			<span>{analyzeError}</span>
		</div>
	{/if}

	{#if astBlocks.length > 0}
		<article class="rounded-lg border border-white/[0.08] bg-obsidian-900 p-6">
			<header class="mb-5 flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] pb-4">
				<div class="min-w-0 space-y-0.5">
					<p class="text-xs font-medium uppercase tracking-wider text-ink-muted">
						Informe Ejecutivo de Remediación
					</p>
					<p class="break-all font-mono text-sm font-medium text-ink-primary">
						{report.domain}
					</p>
				</div>
				<div class="flex flex-wrap items-center gap-3 font-mono text-xs text-ink-muted">
					<span class="tabular-nums text-ink-secondary">
						Riesgo {Math.round(report.riskScore)}/100
					</span>
					<span>{formattedScanDate}</span>
				</div>
			</header>

			<div class="max-w-[70ch] space-y-4">
				{@render renderBlocks(astBlocks)}
			</div>
		</article>
	{:else if !isAnalyzing}
		<div class="rounded-lg border border-white/[0.08] bg-obsidian-900 p-6 text-sm leading-relaxed text-ink-secondary">
			Sin informe IA generado para este escaneo. Pulsa <strong class="text-ink-primary">Generar Informe IA</strong> o exporta los hallazgos con <strong class="text-ink-primary">Descargar .md</strong>.
		</div>
	{/if}
</div>
