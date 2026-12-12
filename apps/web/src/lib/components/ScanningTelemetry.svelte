<script lang="ts">
	interface Props {
		target: string;
	}

	let { target }: Props = $props();

	interface ScanPhase {
		id: string;
		label: string;
		delayMs: number;
		progress: number;
	}

	const PHASES: ScanPhase[] = [
		{
			id: 'crt',
			label: 'Consultando crt.sh',
			delayMs: 0,
			progress: 25
		},
		{
			id: 'dns',
			label: 'Resolviendo DNS y correo',
			delayMs: 900,
			progress: 52
		},
		{
			id: 'http',
			label: 'Leyendo cabeceras HTTP',
			delayMs: 1800,
			progress: 78
		},
		{
			id: 'scoring',
			label: 'Calculando exposición',
			delayMs: 2600,
			progress: 94
		}
	];

	let activePhaseIndex = $state(0);

	$effect(() => {
		const _currentTarget = target;
		activePhaseIndex = 0;

		const timers = PHASES.slice(1).map((phase, idx) =>
			setTimeout(() => {
				activePhaseIndex = idx + 1;
			}, phase.delayMs)
		);

		return () => {
			for (const timerId of timers) {
				clearTimeout(timerId);
			}
		};
	});

	let currentPhase = $derived(PHASES[activePhaseIndex] ?? PHASES[0]);
</script>

<section
	role="status"
	aria-busy="true"
	aria-live="polite"
	class="rounded-lg border border-white/[0.08] bg-obsidian-900 p-5"
>
	<div class="flex flex-wrap items-center justify-between gap-2 text-sm">
		<span class="min-w-0 font-medium text-ink-primary">
			Auditando <span class="break-all font-mono text-[#E5E5E6]">{target}</span>
		</span>
		<span class="flex items-center gap-3 text-xs">
			<span class="text-ink-muted">{currentPhase.label}</span>
			<span class="font-mono tabular-nums text-ink-secondary">{currentPhase.progress}%</span>
		</span>
	</div>

	<div
		role="progressbar"
		aria-label="Progreso de auditoría pasiva"
		aria-valuenow={currentPhase.progress}
		aria-valuemin={0}
		aria-valuemax={100}
		class="mt-3.5 h-[2px] w-full overflow-hidden rounded-full bg-white/[0.08]"
	>
		<div
			class="h-full bg-[#E5E5E6] transition-[width] duration-500 ease-out"
			style="width: {currentPhase.progress}%;"
		></div>
	</div>
</section>
