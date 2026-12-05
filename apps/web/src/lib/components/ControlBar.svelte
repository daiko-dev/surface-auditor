<script lang="ts">
	import { onMount } from 'svelte';

	interface Props {
		domainValue?: string;
		isLoading?: boolean;
		onScan: (domain: string) => void;
		onLoadDemo: () => void;
	}

	let {
		domainValue = $bindable(''),
		isLoading = false,
		onScan,
		onLoadDemo
	}: Props = $props();

	let validationError = $state<string | null>(null);
	let hydrated = $state(false);
	let inputEl: HTMLInputElement | undefined = $state(undefined);

	onMount(() => {
		if (inputEl && inputEl.value && !domainValue) {
			domainValue = inputEl.value;
		}
		hydrated = true;
	});

	const PROTOCOL_RE = /^(?:https?:)?\/\//i;
	const WHITESPACE_RE = /\s/;
	const INVALID_CHARS_RE = /[^a-z0-9.\-:\[\]]/;

	function validateTarget(raw: string): { valid: true; normalized: string } | { valid: false; message: string } {
		const normalized = raw.trim().toLowerCase();

		if (normalized.length === 0) {
			return {
				valid: false,
				message: 'Ingresa un dominio o host objetivo antes de iniciar la auditoría.'
			};
		}

		if (PROTOCOL_RE.test(normalized) || normalized.includes('://')) {
			return {
				valid: false,
				message: 'Ingresa únicamente el dominio o host sin protocolo (por ejemplo: ejemplo.com).'
			};
		}

		if (WHITESPACE_RE.test(normalized)) {
			return {
				valid: false,
				message: 'El dominio objetivo no puede contener espacios internos.'
			};
		}

		if (INVALID_CHARS_RE.test(normalized)) {
			return {
				valid: false,
				message: 'El dominio contiene caracteres no válidos para un nombre de host.'
			};
		}

		return { valid: true, normalized };
	}

	function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		if (isLoading) return;

		const result = validateTarget(domainValue);
		if (!result.valid) {
			validationError = result.message;
			return;
		}

		validationError = null;
		domainValue = result.normalized;
		onScan(result.normalized);
	}

	function handleInput() {
		if (validationError !== null) {
			validationError = null;
		}
	}
</script>

<header class="border-b border-border-subtle/50 bg-obsidian-900">
	<div class="mx-auto max-w-6xl px-4 py-5 sm:px-6">
		<div class="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
			<div class="min-w-0 space-y-2">
				<div class="flex flex-wrap items-baseline gap-x-3 gap-y-1">
					<h1 class="text-2xl font-semibold tracking-tight text-ink-primary sm:text-3xl">
						Surface Auditor
					</h1>
					<span class="font-mono text-xs uppercase tracking-wider text-amber-400">
						Consola OSINT Pasiva
					</span>
				</div>
				<p class="max-w-2xl text-sm text-ink-secondary">
					Inspección técnica de superficie externa: transparencia de certificados, DNS anti-spoofing y cabeceras HTTP defensivas.
				</p>
			</div>

			<p
				class="max-w-md rounded border border-border-subtle/60 bg-obsidian-800 px-3 py-2 text-xs leading-relaxed text-ink-secondary"
			>
				<span class="font-semibold text-amber-400">Uso ético:</span> audita únicamente dominios propios o con autorización expresa; recolección 100% pasiva.
			</p>
		</div>

		<form class="mt-5" data-hydrated={hydrated ? 'true' : 'false'} onsubmit={handleSubmit} novalidate>
			<div class="flex flex-col gap-3 sm:flex-row sm:items-end">
				<div class="min-w-0 flex-1">
					<label
						for="domain-input"
						class="mb-1.5 block text-xs font-medium uppercase tracking-wider text-ink-secondary"
					>
						Dominio objetivo
					</label>
					<input
						bind:this={inputEl}
						id="domain-input"
						name="domain"
						type="text"
						autocomplete="off"
						autocapitalize="none"
						spellcheck="false"
						placeholder="ejemplo.com"
						bind:value={domainValue}
						oninput={handleInput}
						aria-invalid={validationError ? 'true' : undefined}
						aria-describedby={validationError ? 'domain-error' : 'domain-hint'}
						class="min-h-[44px] w-full rounded border border-border-subtle bg-obsidian-800 px-3.5 py-2 font-mono text-sm text-ink-primary placeholder:text-ink-muted focus:border-amber-400 focus:outline-none"
					/>
				</div>

				<div class="flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-3">
					<button
						type="submit"
						disabled={isLoading}
						aria-disabled={isLoading}
						class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded bg-amber-500 px-5 py-2.5 text-sm font-semibold text-obsidian-950 transition-colors hover:bg-amber-400 disabled:opacity-60"
					>
						{isLoading ? 'Auditar Superficie...' : 'Auditar Superficie'}
					</button>

					<button
						type="button"
						onclick={onLoadDemo}
						class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded border border-border-subtle bg-obsidian-800 px-4 py-2.5 text-sm font-medium text-ink-primary transition-colors hover:border-amber-400 hover:text-amber-400"
					>
						Cargar Demo
					</button>
				</div>
			</div>

			{#if validationError}
				<p
					id="domain-error"
					role="alert"
					class="mt-2.5 rounded border border-status-danger/70 bg-obsidian-950 px-3 py-2 text-sm text-status-danger"
				>
					{validationError}
				</p>
			{:else}
				<p id="domain-hint" class="mt-2 text-xs text-ink-muted">
					Introduce un nombre de dominio sin esquema HTTP (ej. <span class="font-mono text-ink-secondary">organizacion.org</span>).
				</p>
			{/if}
		</form>
	</div>
</header>
