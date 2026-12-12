import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
	return twMerge(clsx(inputs));
}

export type SubdomainRole = 'root' | 'api' | 'staging' | 'cdn' | 'mail' | 'auth' | 'app' | 'other';

export interface SubdomainRoleMeta {
	id: SubdomainRole;
	label: string;
	badgeClass: string;
	nodeAccent: string;
}

export const SUBDOMAIN_ROLE_META: Record<SubdomainRole, SubdomainRoleMeta> = {
	root: {
		id: 'root',
		label: 'Raíz',
		badgeClass: 'border-white/[0.14] bg-obsidian-800 text-ink-primary',
		nodeAccent: '#E5E5E6'
	},
	api: {
		id: 'api',
		label: 'API',
		badgeClass: 'border-white/[0.08] bg-obsidian-800 text-ink-secondary',
		nodeAccent: '#94A3B8'
	},
	staging: {
		id: 'staging',
		label: 'Staging',
		badgeClass: 'border-amber-400/30 bg-amber-500/10 text-amber-300',
		nodeAccent: '#FBBF24'
	},
	cdn: {
		id: 'cdn',
		label: 'CDN',
		badgeClass: 'border-white/[0.08] bg-obsidian-800 text-ink-secondary',
		nodeAccent: '#94A3B8'
	},
	mail: {
		id: 'mail',
		label: 'Correo',
		badgeClass: 'border-white/[0.08] bg-obsidian-800 text-ink-secondary',
		nodeAccent: '#94A3B8'
	},
	auth: {
		id: 'auth',
		label: 'Auth',
		badgeClass: 'border-white/[0.08] bg-obsidian-800 text-ink-secondary',
		nodeAccent: '#94A3B8'
	},
	app: {
		id: 'app',
		label: 'App',
		badgeClass: 'border-white/[0.08] bg-obsidian-800 text-ink-secondary',
		nodeAccent: '#94A3B8'
	},
	other: {
		id: 'other',
		label: 'Otro',
		badgeClass: 'border-white/[0.08] bg-obsidian-800 text-ink-muted',
		nodeAccent: '#64748B'
	}
};

export function classifySubdomain(subdomain: string, rootDomain: string): SubdomainRole {
	const cleanSub = subdomain.trim().toLowerCase();
	const cleanRoot = rootDomain.trim().toLowerCase();

	if (cleanSub === cleanRoot || cleanSub === `www.${cleanRoot}`) {
		return 'root';
	}

	const prefix = cleanSub.endsWith(`.${cleanRoot}`)
		? cleanSub.slice(0, -(cleanRoot.length + 1))
		: cleanSub;

	if (/(^|\.)(staging|stage|stg|dev|qa|test|sandbox|beta|preview|uat)(\.|$)/.test(prefix)) {
		return 'staging';
	}
	if (/(^|\.)(api|graphql|grpc|gateway|rest|v1|v2|rpc|webhook)(\.|$)/.test(prefix)) {
		return 'api';
	}
	if (/(^|\.)(auth|sso|login|oauth|id|identity|accounts|iam|keycloak)(\.|$)/.test(prefix)) {
		return 'auth';
	}
	if (/(^|\.)(mail|mx|smtp|imap|pop|webmail|spf|dkim|dmarc|newsletter)(\.|$)/.test(prefix)) {
		return 'mail';
	}
	if (/(^|\.)(cdn|static|assets|media|img|images|files|edge|storage|s3|blob)(\.|$)/.test(prefix)) {
		return 'cdn';
	}
	if (/(^|\.)(app|portal|dashboard|console|admin|panel|web|client|docs|status)(\.|$)/.test(prefix)) {
		return 'app';
	}

	return 'other';
}
