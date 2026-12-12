<script lang="ts">
	import { tick } from 'svelte';
	import CornerDownLeft from 'lucide-svelte/icons/corner-down-left';
	import FileText from 'lucide-svelte/icons/file-text';
	import GitCompare from 'lucide-svelte/icons/git-compare';
	import Globe from 'lucide-svelte/icons/globe';
	import Layers from 'lucide-svelte/icons/layers';
	import Lock from 'lucide-svelte/icons/lock';
	import Play from 'lucide-svelte/icons/play';
	import Search from 'lucide-svelte/icons/search';
	import Server from 'lucide-svelte/icons/server';
	import Sparkles from 'lucide-svelte/icons/sparkles';
	import Terminal from 'lucide-svelte/icons/terminal';
	import X from 'lucide-svelte/icons/x';

	type TabId = 'subdomains' | 'dns' | 'http' | 'ai';
	type ViewId = 'console' | 'diff';

	interface Props {
		open?: boolean;
		hasReport?: boolean;
		onScan: (domain: string) => void;
		onLoadDemo: () => void;
		onSelectView?: (view: ViewId) => void;
		onSelectTab?: (tab: TabId) => void;
		onDownloadMarkdown?: () => void;
	}

	let {
		open = $bindable(false),
		hasReport = false,
		onScan,
		onLoadDemo,
		onSelectView,
		onSelectTab,
		onDownloadMarkdown
	}: Props = $props();

	interface PaletteAction {
		id: string;
		label: string;
		description: string;
		keywords: string;
		shortcut?: string;
		icon: typeof Search;
		run: () => void;
	}

	let query = $state('');
	let selectedIndex = $state(0);
	let searchInputEl: HTMLInputElement | undefined = $state(undefined);

	const DOMAIN_CANDIDATE_RE =
		/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

	let normalizedQuery = $derived(query.trim().toLowerCase());
	let isDomainCandidate = $derived(DOMAIN_CANDIDATE_RE.test(normalizedQuery));

	let staticActions = $derived.by<PaletteAction[]>(() => {
		const items: PaletteAction[] = [
			{
				id: 'load-demo',
				label: 'Cargar reporte Demo',
				description: 'Inspecciona el conjunto de datos offline sin llamadas al servidor',
				keywords: 'demo offline muestra cargar ejemplo',
				icon: Play,
				run: () => onLoadDemo()
			},
			{
				id: 'view-console',
				label: 'Ir a Consola',
				description: 'Mostrar el espacio principal de inspección de dominio',
				keywords: 'consola inicio auditoria escaner',
				icon: Terminal,
				run: () => onSelectView?.('console')
			},
			{
				id: 'view-diff',
				label: 'Ir a Evolución e Historial',
				description: 'Consultar auditorías previas y diferencias de subdominios',
				keywords: 'evolucion historial diff escaneos previos comparar',
				icon: GitCompare,
				run: () => onSelectView?.('diff')
			}
		];

		if (hasReport) {
			items.push(
				{
					id: 'tab-subdomains',
					label: 'Ver Subdominios',
					description: 'Cambiar a la pestaña de transparencia de certificados y grafo',
					keywords: 'subdominios crt grafo certificados',
					icon: Layers,
					run: () => {
						onSelectView?.('console');
						onSelectTab?.('subdomains');
					}
				},
				{
					id: 'tab-dns',
					label: 'Ver DNS y Correo',
					description: 'Cambiar a la pestaña de registros DNS, SPF y DMARC',
					keywords: 'dns correo mx spf dmarc ns txt',
					icon: Server,
					run: () => {
						onSelectView?.('console');
						onSelectTab?.('dns');
					}
				},
				{
					id: 'tab-http',
					label: 'Ver Cabeceras HTTP',
					description: 'Cambiar a la pestaña de cabeceras defensivas y stack expuesto',
					keywords: 'http headers cabeceras hsts csp seguridad',
					icon: Lock,
					run: () => {
						onSelectView?.('console');
						onSelectTab?.('http');
					}
				},
				{
					id: 'tab-ai',
					label: 'Ver Reporte IA',
					description: 'Cambiar a la pestaña de análisis ejecutivo y exportación',
					keywords: 'ia reporte informe resumen ejecutivo',
					icon: Sparkles,
					run: () => {
						onSelectView?.('console');
						onSelectTab?.('ai');
					}
				},
				{
					id: 'download-md',
					label: 'Descargar informe .md',
					description: 'Exportar telemetría y análisis actual en formato Markdown',
					keywords: 'descargar exportar markdown md archivo',
					icon: FileText,
					run: () => onDownloadMarkdown?.()
				}
			);
		}

		return items;
	});

	let visibleActions = $derived.by<PaletteAction[]>(() => {
		const term = normalizedQuery;
		const filtered = !term
			? staticActions
			: staticActions.filter((action) => {
					const haystack = `${action.label} ${action.description} ${action.keywords}`.toLowerCase();
					return haystack.includes(term);
				});

		if (isDomainCandidate) {
			const scanAction: PaletteAction = {
				id: `scan-${normalizedQuery}`,
				label: `Auditar dominio: ${normalizedQuery}`,
				description: 'Ejecutar recolección pasiva OSINT sobre este objetivo',
				keywords: normalizedQuery,
				shortcut: 'Enter',
				icon: Globe,
				run: () => {
					onSelectView?.('console');
					onScan(normalizedQuery);
				}
			};
			return [scanAction, ...filtered];
		}

		return filtered;
	});

	let dialogEl: HTMLDialogElement | undefined = $state(undefined);

	$effect(() => {
		if (!dialogEl) return;
		if (open) {
			query = '';
			selectedIndex = 0;
			if (!dialogEl.open) {
				dialogEl.showModal();
			}
			void tick().then(() => searchInputEl?.focus());
		} else if (dialogEl.open) {
			dialogEl.close();
		}
	});

	$effect(() => {
		if (visibleActions.length === 0) {
			selectedIndex = 0;
		} else if (selectedIndex >= visibleActions.length) {
			selectedIndex = 0;
		}
	});

	function executeAction(action: PaletteAction | undefined) {
		if (!action) return;
		open = false;
		action.run();
	}

	function handleDialogCancel(event: Event) {
		event.preventDefault();
		open = false;
	}

	function handleBackdropClick(event: MouseEvent) {
		if (event.target === dialogEl) {
			open = false;
		}
	}

	function handleKeydown(event: KeyboardEvent) {
		if (event.key === 'Escape') {
			event.preventDefault();
			open = false;
			return;
		}
		if (visibleActions.length === 0) return;

		if (event.key === 'ArrowDown') {
			event.preventDefault();
			selectedIndex = (selectedIndex + 1) % visibleActions.length;
		} else if (event.key === 'ArrowUp') {
			event.preventDefault();
			selectedIndex = (selectedIndex - 1 + visibleActions.length) % visibleActions.length;
		} else if (event.key === 'Enter') {
			event.preventDefault();
			executeAction(visibleActions[selectedIndex] ?? visibleActions[0]);
		}
	}
</script>

<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<dialog
	bind:this={dialogEl}
	aria-labelledby="command-palette-title"
	aria-describedby="command-palette-desc"
	oncancel={handleDialogCancel}
	onclick={handleBackdropClick}
	onkeydown={handleKeydown}
	class="fixed left-1/2 top-[12vh] z-50 m-0 w-[calc(100%-2rem)] max-w-xl -translate-x-1/2 overflow-hidden rounded-xl border border-white/[0.12] bg-obsidian-900 p-0 text-ink-primary shadow-2xl backdrop:bg-black/75 backdrop:backdrop-blur-xs"
>
	<h2 id="command-palette-title" class="sr-only">
		Paleta de comandos
	</h2>
	<p id="command-palette-desc" class="sr-only">
		Busca acciones rápidas, cambia de vista o escribe un dominio para auditarlo.
	</p>

	<div class="flex items-center gap-2 border-b border-white/[0.08] p-2.5">
		<Search class="ml-1.5 h-4 w-4 shrink-0 text-ink-muted" aria-hidden="true" />
		<label for="command-palette-input" class="sr-only">
			Buscar comando o escribir dominio
		</label>
		<input
			bind:this={searchInputEl}
			id="command-palette-input"
			type="text"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			placeholder="Escribe un dominio o busca un comando..."
			bind:value={query}
			class="min-h-[44px] w-full min-w-0 rounded-lg border border-transparent bg-transparent px-2 font-mono text-sm text-ink-primary placeholder:text-ink-muted focus:border-white/[0.12]"
		/>

		<button
			type="button"
			onclick={() => (open = false)}
			aria-label="Cerrar paleta de comandos"
			class="inline-flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center rounded-lg border border-white/[0.08] bg-transparent text-ink-muted transition-colors hover:bg-obsidian-800 hover:text-ink-primary"
		>
			<X class="h-4 w-4" aria-hidden="true" />
		</button>
	</div>

	<div
		role="listbox"
		aria-label="Acciones disponibles"
		class="max-h-[56vh] space-y-1 overflow-y-auto p-2"
	>
		{#if visibleActions.length > 0}
			{#each visibleActions as action, index (action.id)}
				{@const IconComponent = action.icon}
				{@const isSelected = index === selectedIndex}
				<button
					type="button"
					role="option"
					aria-selected={isSelected ? 'true' : 'false'}
					onmouseenter={() => (selectedIndex = index)}
					onclick={() => executeAction(action)}
					class="flex min-h-[44px] min-w-[44px] w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left transition-colors {isSelected
						? 'bg-obsidian-800 text-ink-primary'
						: 'bg-transparent text-ink-secondary hover:bg-obsidian-800/60 hover:text-ink-primary'}"
				>
					<div class="flex min-w-0 items-center gap-3">
						<span
							class="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-white/[0.08] bg-[#0C0D10] {isSelected
								? 'text-[#E5E5E6]'
								: 'text-ink-muted'}"
							aria-hidden="true"
						>
							<IconComponent class="h-4 w-4" />
						</span>
						<div class="min-w-0">
							<p class="truncate text-sm font-medium text-ink-primary">
								{action.label}
							</p>
							<p class="truncate text-xs text-ink-muted">
								{action.description}
							</p>
						</div>
					</div>

					<span
						class="inline-flex shrink-0 items-center gap-1 rounded border border-white/[0.08] bg-[#0C0D10] px-2 py-0.5 font-mono text-[11px] text-ink-muted"
					>
						{#if action.shortcut}
							{action.shortcut}
						{:else}
							<CornerDownLeft class="h-3 w-3" aria-hidden="true" />
						{/if}
					</span>
				</button>
			{/each}
		{:else}
			<p class="px-4 py-6 text-center text-sm text-ink-muted">
				No se encontraron comandos coincidentes. Ingresa un dominio válido (ej. organizacion.org) para auditarlo.
			</p>
		{/if}
	</div>

	<div
		class="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.08] px-4 py-2.5 text-xs text-ink-muted"
	>
		<span>Navega con flechas arriba/abajo y confirma con Enter</span>
		<span class="font-mono text-ink-secondary">Esc para cerrar</span>
	</div>
</dialog>
