<script lang="ts">
	import { onMount } from 'svelte';
	import {
		SvelteFlow,
		Controls,
		Background,
		BackgroundVariant,
		MiniMap,
		Panel,
		Position,
		type Node,
		type Edge
	} from '@xyflow/svelte';
	import '@xyflow/svelte/style.css';
	import Info from 'lucide-svelte/icons/info';
	import { toast } from 'svelte-sonner';
	import type { CrtScanResult } from '#lib/types.ts';
	import { classifySubdomain, SUBDOMAIN_ROLE_META, type SubdomainRole } from '#lib/utils.ts';

	interface Props {
		crt: CrtScanResult;
		domain: string;
		onCopySubdomain?: (sub: string) => void;
	}

	let { crt, domain, onCopySubdomain }: Props = $props();

	const MAX_GRAPH_NODES = 45;
	const ROLE_ORDER: SubdomainRole[] = ['api', 'staging', 'auth', 'mail', 'cdn', 'app', 'root', 'other'];

	let nodes = $state.raw<Node[]>([]);
	let edges = $state.raw<Edge[]>([]);
	let prefersReducedMotion = $state(false);

	let uniqueSubdomains = $derived(
		Array.from(
			new Set(
				crt.subdomains
					.map((item) => item.trim())
					.filter((item) => item.length > 0)
			)
		)
	);

	let visibleSubdomains = $derived(uniqueSubdomains.slice(0, MAX_GRAPH_NODES));
	let isCapped = $derived(uniqueSubdomains.length > MAX_GRAPH_NODES);

	onMount(() => {
		if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
		const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
		prefersReducedMotion = mq.matches;
		const onChange = (event: MediaQueryListEvent) => {
			prefersReducedMotion = event.matches;
		};
		mq.addEventListener('change', onChange);
		return () => mq.removeEventListener('change', onChange);
	});

	function radialPositions(dx: number, dy: number): { target: Position; source: Position } {
		if (Math.abs(dx) >= Math.abs(dy)) {
			return dx >= 0
				? { target: Position.Left, source: Position.Right }
				: { target: Position.Right, source: Position.Left };
		}
		return dy >= 0
			? { target: Position.Top, source: Position.Bottom }
			: { target: Position.Bottom, source: Position.Top };
	}

	function buildTopologyGraph(
		subdomains: string[],
		rootDomain: string,
		reducedMotion: boolean
	): { nodes: Node[]; edges: Edge[] } {
		if (subdomains.length === 0) {
			return { nodes: [], edges: [] };
		}

		const grouped = new Map<SubdomainRole, string[]>();
		for (const sub of subdomains) {
			const role = classifySubdomain(sub, rootDomain);
			const bucket = grouped.get(role);
			if (bucket) {
				bucket.push(sub);
			} else {
				grouped.set(role, [sub]);
			}
		}

		const activeRoles = ROLE_ORDER.filter((role) => (grouped.get(role)?.length ?? 0) > 0);
		const clusterCount = activeRoles.length;
		const nextNodes: Node[] = [];
		const nextEdges: Edge[] = [];

		const primaryClusterPos = clusterCount === 1 ? radialPositions(240, 0) : null;

		nextNodes.push({
			id: 'hub-root',
			type: 'input',
			position: { x: 0, y: 0 },
			sourcePosition: primaryClusterPos ? primaryClusterPos.source : Position.Bottom,
			draggable: true,
			selectable: true,
			ariaLabel: `Dominio raíz ${rootDomain}`,
			data: {
				label: rootDomain,
				kind: 'root'
			},
			style:
				'width: auto; min-width: 170px; max-width: 280px; padding: 10px 14px; border-radius: 8px; border: 1px solid rgba(255, 255, 255, 0.12); background: #0E0F12; color: #F4F5F6; font-family: var(--font-mono); font-size: 12px; font-weight: 600; overflow-wrap: anywhere;'
		});

		const clusterRadius = clusterCount === 1 ? 240 : Math.max(240, clusterCount * 46);
		const sectorSpan = (2 * Math.PI) / Math.max(1, clusterCount);

		activeRoles.forEach((role, roleIdx) => {
			const items = grouped.get(role) ?? [];
			const meta = SUBDOMAIN_ROLE_META[role];
			const isStaging = role === 'staging';
			const borderColor = isStaging ? 'rgba(251, 191, 36, 0.55)' : 'rgba(255, 255, 255, 0.12)';
			const baseAngle = clusterCount === 1 ? 0 : -Math.PI / 2 + roleIdx * sectorSpan;
			const cx = Math.round(Math.cos(baseAngle) * clusterRadius);
			const cy = Math.round(Math.sin(baseAngle) * clusterRadius);
			const clusterHandlePos = radialPositions(cx, cy);
			const clusterId = `cluster-${role}`;

			nextNodes.push({
				id: clusterId,
				type: 'default',
				position: { x: cx, y: cy },
				targetPosition: clusterHandlePos.target,
				sourcePosition: clusterHandlePos.source,
				draggable: true,
				selectable: true,
				ariaLabel: `Grupo ${meta.label} con ${items.length} subdominios`,
				data: {
					label: `${meta.label} (${items.length})`,
					kind: 'cluster',
					role
				},
				style: `width: auto; min-width: 144px; max-width: 210px; padding: 8px 12px; border-radius: 8px; border: 1px solid ${borderColor}; background: #0E0F12; color: ${isStaging ? '#FCD34D' : '#F4F5F6'}; font-size: 12px; font-weight: 600;`
			});

			nextEdges.push({
				id: `edge-root-${role}`,
				source: 'hub-root',
				target: clusterId,
				type: 'default',
				animated: !reducedMotion,
				style: isStaging
					? 'stroke: rgba(251, 191, 36, 0.45); stroke-width: 1.5px;'
					: 'stroke: rgba(138, 143, 152, 0.45); stroke-width: 1.5px;'
			});

			const arcSpan =
				clusterCount === 1
					? Math.PI * 1.45
					: Math.min(Math.PI * 0.85, Math.max(0.55, sectorSpan * 0.85));

			let cursor = 0;
			let ring = 0;
			while (cursor < items.length) {
				const ringRadius = 215 + ring * 140;
				const minArcStep = clusterCount === 1 ? 205 : 190;
				const capacity =
					ring === 0 && items.length <= 3
						? items.length
						: Math.max(1, Math.floor((ringRadius * arcSpan) / minArcStep));
				const ringItems = items.slice(cursor, cursor + capacity);
				const countInRing = ringItems.length;
				const ringStagger = ring % 2 === 1 && countInRing > 1 ? 0.08 : 0;

				ringItems.forEach((sub, idx) => {
					const offsetRatio =
						countInRing === 1 ? 0 : idx / (countInRing - 1) - 0.5;
					const leafAngle = baseAngle + offsetRatio * arcSpan + ringStagger;
					const lx = Math.round(cx + Math.cos(leafAngle) * ringRadius);
					const ly = Math.round(cy + Math.sin(leafAngle) * ringRadius);
					const leafPos = radialPositions(lx - cx, ly - cy);
					const leafId = `sub-${sub}`;

					nextNodes.push({
						id: leafId,
						type: 'output',
						position: { x: lx, y: ly },
						targetPosition: leafPos.target,
						draggable: true,
						selectable: true,
						ariaLabel: `Subdominio ${sub}. Clic para copiar`,
						data: {
							label: sub,
							kind: 'subdomain',
							subdomain: sub,
							role
						},
						style: `width: auto; min-width: 150px; max-width: 320px; padding: 7px 12px; border-radius: 8px; border: 1px solid ${borderColor}; background: #16181D; color: #F4F5F6; font-family: var(--font-mono); font-size: 11px; cursor: pointer; overflow-wrap: anywhere;`
					});

					nextEdges.push({
						id: `edge-${role}-${sub}`,
						source: clusterId,
						target: leafId,
						type: 'default',
						style: isStaging
							? 'stroke: rgba(251, 191, 36, 0.38); stroke-width: 1.25px;'
							: 'stroke: rgba(138, 143, 152, 0.35); stroke-width: 1.25px;'
					});
				});

				cursor += countInRing;
				ring += 1;
			}
		});

		return { nodes: nextNodes, edges: nextEdges };
	}

	$effect(() => {
		const built = buildTopologyGraph(visibleSubdomains, domain, prefersReducedMotion);
		nodes = built.nodes;
		edges = built.edges;
	});

	async function handleNodeClick({ node }: { node: Node; event: MouseEvent | TouchEvent }) {
		if (node.data?.kind !== 'subdomain') return;
		const sub = typeof node.data.subdomain === 'string' ? node.data.subdomain : '';
		if (!sub) return;

		try {
			if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
				await navigator.clipboard.writeText(sub);
				toast.success(`Copiado: ${sub}`);
			} else {
				toast.error('Portapapeles no disponible en este navegador.');
			}
		} catch {
			toast.error('No se pudo copiar al portapapeles.');
		}

		onCopySubdomain?.(sub);
	}
</script>

{#if uniqueSubdomains.length === 0}
	<div class="flex h-[260px] w-full flex-col items-center justify-center rounded-lg border border-white/[0.08] bg-obsidian-950 p-6 text-center">
		<p class="text-sm font-semibold text-ink-primary">Sin subdominios para graficar</p>
		<p class="mt-1.5 max-w-md text-xs leading-relaxed text-ink-muted">
			No se registraron subdominios públicos en certificados de transparencia para <span class="font-mono text-ink-secondary">{domain}</span>.
		</p>
	</div>
{:else}
	<div
		class="surface-flow h-[440px] w-full overflow-hidden rounded-lg border border-white/[0.08] bg-obsidian-950"
		role="region"
		aria-label={`Topología radial de subdominios de ${domain}`}
	>
		<SvelteFlow
			bind:nodes
			bind:edges
			fitView
			fitViewOptions={{ padding: 0.2 }}
			nodeOrigin={[0.5, 0.5]}
			minZoom={0.2}
			maxZoom={2}
			nodesConnectable={false}
			elementsSelectable={true}
			proOptions={{ hideAttribution: true }}
			onnodeclick={handleNodeClick}
			ariaLabelConfig={{
				'controls.ariaLabel': 'Controles de navegación del grafo',
				'controls.zoomIn.ariaLabel': 'Acercar vista',
				'controls.zoomOut.ariaLabel': 'Alejar vista',
				'controls.fitView.ariaLabel': 'Ajustar grafo a la pantalla',
				'minimap.ariaLabel': 'Minimapa de topología'
			}}
		>
			<Background
				variant={BackgroundVariant.Dots}
				gap={20}
				size={1}
				patternColor="rgba(255, 255, 255, 0.1)"
			/>

			<Controls
				position="bottom-left"
				showLock={false}
				buttonBgColor="#16181D"
				buttonBgColorHover="#1E2128"
				buttonColor="#F4F5F6"
				buttonBorderColor="rgba(255, 255, 255, 0.4)"
			/>

			<MiniMap
				position="bottom-right"
				class="hidden sm:block"
				bgColor="#0E0F12"
				maskColor="rgba(8, 9, 10, 0.72)"
				maskStrokeColor="rgba(255, 255, 255, 0.2)"
				ariaLabel="Minimapa de topología"
				nodeColor={(node) =>
					node.data?.role === 'staging'
						? '#FBBF24'
						: node.data?.kind === 'root'
							? '#F4F5F6'
							: '#8A8F98'}
			/>

			<Panel position="top-left">
				<div class="flex flex-wrap items-center gap-2">
					{#if isCapped}
						<div class="inline-flex items-center gap-1.5 rounded-full border border-amber-400/35 bg-obsidian-900/95 px-3 py-1.5 text-xs font-medium text-amber-300">
							<Info class="h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
							<span>Mostrando {MAX_GRAPH_NODES} de {uniqueSubdomains.length} subdominios</span>
						</div>
					{/if}
					<div class="inline-flex items-center gap-1.5 rounded-full border border-white/[0.08] bg-obsidian-900/95 px-3 py-1.5 text-xs text-ink-secondary">
						<span>Haz clic en un subdominio para copiar</span>
					</div>
				</div>
			</Panel>
		</SvelteFlow>
	</div>
{/if}

<style>
	.surface-flow :global(.svelte-flow__controls) {
		background-color: #16181d;
		border: 1px solid rgba(255, 255, 255, 0.4);
	}

	.surface-flow :global(.svelte-flow__controls-button) {
		min-width: 44px;
		min-height: 44px;
		border-bottom-color: rgba(255, 255, 255, 0.4);
	}

	.surface-flow :global(.svelte-flow__handle) {
		background-color: #16181d;
		border-color: rgba(255, 255, 255, 0.25);
	}
</style>
