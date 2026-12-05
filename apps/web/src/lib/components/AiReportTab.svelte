<script lang="ts">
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

	let astBlocks = $derived(aiMarkdown ? parseMarkdownAst(aiMarkdown) : []);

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
			} else {
				await navigator.clipboard.writeText(aiMarkdown);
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

	function handleDownloadMarkdown() {
		const content = buildMarkdownReport(report, aiMarkdown);
		const filename = sanitizeReportFilename(report.domain);
		downloadMarkdownFile(filename, content);
	}
</script>

{#snippet renderInlines(inlines: MarkdownInline[])}
	{#each inlines as node, index (index)}
		{#if node.type === 'text'}
			{node.value}
		{:else if node.type === 'strong'}
			<strong class="font-semibold text-ink-primary">{@render renderInlines(node.children)}</strong>
		{:else if node.type === 'code'}
			<code class="rounded bg-obsidian-950 px-1.5 py-0.5 font-mono text-xs text-amber-400 break-all">
				{node.value}
			</code>
		{:else if node.type === 'link'}
			<a
				href={node.href}
				target="_blank"
				rel="noopener noreferrer"
				class="inline-flex min-h-[44px] min-w-[44px] items-center text-amber-400 underline underline-offset-4 hover:text-ink-primary"
			>
				{node.label}
			</a>
		{/if}
	{/each}
{/snippet}

{#snippet renderBlocks(blocks: MarkdownBlock[])}
	{#each blocks as block, index (index)}
		{#if block.type === 'heading'}
			{#if block.level <= 2}
				<h2 class="pt-2 text-lg font-semibold text-ink-primary">
					{@render renderInlines(block.children)}
				</h2>
			{:else}
				<h3 class="pt-1 text-base font-semibold text-ink-primary">
					{@render renderInlines(block.children)}
				</h3>
			{/if}
		{:else if block.type === 'paragraph'}
			<p class="text-sm leading-relaxed text-ink-secondary">
				{@render renderInlines(block.children)}
			</p>
		{:else if block.type === 'list'}
			{#if block.ordered}
				<ol class="list-decimal space-y-1.5 pl-5 text-sm leading-relaxed text-ink-secondary">
					{#each block.items as item, itemIdx (itemIdx)}
						<li>{@render renderInlines(item)}</li>
					{/each}
				</ol>
			{:else}
				<ul class="list-disc space-y-1.5 pl-5 text-sm leading-relaxed text-ink-secondary">
					{#each block.items as item, itemIdx (itemIdx)}
						<li>{@render renderInlines(item)}</li>
					{/each}
				</ul>
			{/if}
		{:else if block.type === 'code'}
			<pre class="overflow-x-auto rounded border border-border-subtle/60 bg-obsidian-950 p-3 font-mono text-xs leading-relaxed text-ink-primary"><code>{block.value}</code></pre>
		{:else if block.type === 'blockquote'}
			<blockquote class="space-y-2 border-l-2 border-amber-500 bg-obsidian-950/70 py-2 pl-4 pr-3">
				{@render renderBlocks(block.children)}
			</blockquote>
		{/if}
	{/each}
{/snippet}

<div class="space-y-5">
	<div class="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
		<div class="flex flex-wrap items-center gap-3">
			<button
				type="button"
				onclick={handleGenerateAi}
				disabled={isAnalyzing}
				aria-disabled={isAnalyzing}
				class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded bg-amber-500 px-4 py-2.5 text-sm font-semibold text-obsidian-950 transition-colors hover:bg-amber-400 disabled:opacity-60"
			>
				{isAnalyzing ? 'Generando informe...' : 'Generar Informe IA'}
			</button>

			{#if aiMarkdown && aiMarkdown.trim().length > 0}
				<button
					type="button"
					onclick={handleCopyReport}
					class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded border border-border-subtle bg-obsidian-800 px-4 py-2.5 text-sm font-medium text-ink-primary transition-colors hover:border-amber-400 hover:text-amber-400"
				>
					{copyStatus === 'copied'
						? 'Copiado'
						: copyStatus === 'error'
							? 'Portapapeles bloqueado'
							: 'Copiar reporte'}
				</button>
			{/if}
		</div>

		<button
			type="button"
			onclick={handleDownloadMarkdown}
			class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded border border-border-subtle bg-obsidian-800 px-4 py-2.5 text-sm font-medium text-ink-primary transition-colors hover:border-amber-400 hover:text-amber-400"
		>
			Descargar .md
		</button>
	</div>

	{#if isAnalyzing}
		<div
			role="status"
			aria-busy="true"
			class="rounded border border-border-subtle/70 bg-obsidian-800 p-4 text-sm text-ink-secondary"
		>
			Generando informe técnico de remediación para <span class="font-mono text-ink-primary">{report.domain}</span>.
		</div>
	{/if}

	{#if analyzeError}
		<div
			role="alert"
			class="rounded border border-status-danger/70 bg-obsidian-950 p-4 text-sm text-status-danger"
		>
			{analyzeError}
		</div>
	{/if}

	{#if astBlocks.length > 0}
		<article class="space-y-3 rounded border border-border-subtle/60 bg-obsidian-800 p-5">
			{@render renderBlocks(astBlocks)}
		</article>
	{:else if !isAnalyzing}
		<div class="rounded border border-border-subtle/60 bg-obsidian-800 p-4 text-sm leading-relaxed text-ink-secondary">
			No hay un análisis ejecutivo generado todavía para este escaneo. Pulsa <strong class="text-ink-primary">Generar Informe IA</strong> para sintetizar prioridades de mitigación, o usa <strong class="text-ink-primary">Descargar .md</strong> para exportar los hallazgos técnicos directamente.
		</div>
	{/if}
</div>
