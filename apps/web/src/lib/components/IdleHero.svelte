<script lang="ts">
	import Magnetic from '#lib/motion-core/magnetic/Magnetic.svelte';
	import TextLoop from '#lib/motion-core/text-loop/TextLoop.svelte';

	interface Props {
		onLoadDemo: () => void;
		onOpenCommandPalette?: () => void;
	}

	let { onLoadDemo, onOpenCommandPalette }: Props = $props();

	const CAPABILITIES = [
		'subdominios en crt.sh',
		'postura SPF y DMARC',
		'cabeceras HTTP defensivas',
		'síntesis ejecutiva con IA'
	];
</script>

<section
	aria-label="Inicio de auditoría pasiva"
	class="mx-auto max-w-2xl py-16 text-left sm:py-24 sm:text-center"
>
	<h1 class="text-balance text-2xl font-semibold tracking-tight text-ink-primary sm:text-3xl">
		Audita la superficie pública de un dominio
	</h1>
	<p class="mx-auto mt-3 max-w-lg text-sm leading-relaxed text-ink-muted">
		Inspección pasiva de{' '}
		<TextLoop texts={CAPABILITIES} interval={2400} class="font-medium text-ink-primary" />.
	</p>

	<div class="mt-7 flex flex-wrap items-center gap-3 sm:justify-center">
		<Magnetic duration={0.45} ease="power3.out">
			<button
				type="button"
				onclick={onLoadDemo}
				class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-lg border border-[#5E626A] bg-obsidian-900 px-4 text-sm font-medium text-ink-primary hover:border-[#8A8F98] hover:bg-obsidian-800"
			>
				Probar con dominio demo
			</button>
		</Magnetic>

		<button
			type="button"
			onclick={() => onOpenCommandPalette?.()}
			class="inline-flex min-h-[44px] min-w-[44px] items-center justify-center rounded-lg px-3.5 text-sm text-ink-muted hover:text-ink-primary"
		>
			Comandos (Ctrl+K)
		</button>
	</div>
</section>
