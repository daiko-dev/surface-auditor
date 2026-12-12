<script lang="ts">
	import { onMount } from 'svelte';
	import Menu from 'lucide-svelte/icons/menu';

	interface Props {
		domainValue?: string;
		isLoading?: boolean;
		onScan: (domain: string) => void;
		onLoadDemo: () => void;
		onOpenMobileMenu?: () => void;
	}

	let {
		domainValue = $bindable(''),
		isLoading = false,
		onScan,
		onLoadDemo,
		onOpenMobileMenu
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

	function validateTarget(
		raw: string
	): { valid: true; normalized: string } | { valid: false; message: string } {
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

<header class="border-b border-white/[0.08] bg-obsidian-950">
	<div class="mx-auto w-full max-w-6xl px-4 py-3 sm:px-6">
		<div class="flex items-start gap-2 sm:items-center">
			{#if onOpenMobileMenu}
				<button
					type="button"
					onclick={onOpenMobileMenu}
					aria-label="Abrir menú lateral"
					class="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center rounded-lg border border-[#5E626A] bg-obsidian-900 text-ink-secondary transition-colors hover:bg-obsidian-800 hover:text-ink-primary lg:hidden"
				>
					<Menu class="h-4 w-4" aria-hidden="true" />
				</button>
			{/if}

			<form
				class="min-w-0 flex-1"
				data-hydrated={hydrated ? 'true' : 'false'}
				onsubmit={handleSubmit}
				novalidate
			>
				<div class="flex flex-col gap-2 sm:flex-row sm:items-center">
					<label for="domain-input" class="sr-only">Dominio objetivo</label>
					<input
						bind:this={inputEl}
						id="domain-input"
						name="domain"
						type="text"
						autocomplete="off"
						autocapitalize="none"
						spellcheck="false"
						placeholder="Auditar dominio (ej. ejemplo.com)"
						bind:value={domainValue}
						oninput={handleInput}
						aria-invalid={validationError ? 'true' : undefined}
						aria-describedby={validationError ? 'domain-error' : 'domain-hint'}
						class="min-h-[44px] w-full min-w-0 flex-1 rounded-lg border border-[#5E626A] bg-obsidian-900 px-3 font-mono text-sm text-ink-primary placeholder:text-ink-muted transition-colors focus:border-[#E5E5E6]"
					/>

					<div class="flex flex-wrap items-center gap-2 sm:shrink-0 sm:flex-nowrap">
						<button
							type="submit"
							disabled={isLoading}
							aria-disabled={isLoading}
							class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-lg bg-[#E5E5E6] px-4 text-sm font-medium whitespace-nowrap text-[#08090A] transition-colors hover:bg-white disabled:opacity-50"
						>
							{isLoading ? 'Auditar Superficie...' : 'Auditar Superficie'}
						</button>

						<button
							type="button"
							onclick={onLoadDemo}
							class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-lg border border-[#5E626A] bg-transparent px-3.5 text-sm font-medium whitespace-nowrap text-ink-secondary transition-colors hover:bg-obsidian-800 hover:text-ink-primary"
						>
							Cargar Demo
						</button>
					</div>
				</div>

				<p id="domain-hint" class="sr-only">
					Introduce un nombre de dominio sin esquema HTTP (por ejemplo: ejemplo.com).
				</p>

				{#if validationError}
					<p id="domain-error" role="alert" class="mt-2 text-xs text-status-danger">
						{validationError}
					</p>
				{/if}
			</form>
		</div>
	</div>
</header>
