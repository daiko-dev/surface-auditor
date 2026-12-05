export type MarkdownInline =
	| { type: 'text'; value: string }
	| { type: 'strong'; children: MarkdownInline[] }
	| { type: 'code'; value: string }
	| { type: 'link'; label: string; href: string };

export type MarkdownBlock =
	| { type: 'heading'; level: 1 | 2 | 3 | 4; children: MarkdownInline[] }
	| { type: 'paragraph'; children: MarkdownInline[] }
	| { type: 'list'; ordered: boolean; items: MarkdownInline[][] }
	| { type: 'code'; lang: string | null; value: string }
	| { type: 'blockquote'; children: MarkdownBlock[] };

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const HEADING_RE = /^(#{1,6})\s+(.*)$/;
const UNORDERED_ITEM_RE = /^[-*+]\s+(.*)$/;
const ORDERED_ITEM_RE = /^\d+\.\s+(.*)$/;
const FENCE_RE = /^```([a-zA-Z0-9_-]+)?\s*$/;

export function isSafeHttpUrl(rawHref: string): string | null {
	if (typeof rawHref !== 'string' || CONTROL_CHARS_RE.test(rawHref)) {
		return null;
	}
	const trimmed = rawHref.trim();
	if (!/^https?:\/\//i.test(trimmed)) {
		return null;
	}
	try {
		const parsed = new URL(trimmed);
		if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
			return null;
		}
		return trimmed;
	} catch {
		return null;
	}
}

function pushText(nodes: MarkdownInline[], value: string): void {
	if (!value) return;
	const prev = nodes[nodes.length - 1];
	if (prev && prev.type === 'text') {
		prev.value += value;
	} else {
		nodes.push({ type: 'text', value });
	}
}

function parseInlines(input: string, depth = 0): MarkdownInline[] {
	const nodes: MarkdownInline[] = [];
	let i = 0;

	while (i < input.length) {
		if (input[i] === '`') {
			const end = input.indexOf('`', i + 1);
			if (end > i + 1) {
				nodes.push({ type: 'code', value: input.slice(i + 1, end) });
				i = end + 1;
				continue;
			}
		}

		if (depth < 4 && (input.startsWith('**', i) || input.startsWith('__', i))) {
			const marker = input.slice(i, i + 2);
			const end = input.indexOf(marker, i + 2);
			if (end > i + 2) {
				const inner = input.slice(i + 2, end);
				nodes.push({ type: 'strong', children: parseInlines(inner, depth + 1) });
				i = end + 2;
				continue;
			}
		}

		if (input[i] === '[') {
			const closeBracket = input.indexOf(']', i + 1);
			if (closeBracket > i + 1 && input[closeBracket + 1] === '(') {
				const closeParen = input.indexOf(')', closeBracket + 2);
				if (closeParen !== -1) {
					const label = input.slice(i + 1, closeBracket);
					const rawHref = input.slice(closeBracket + 2, closeParen);
					const safeHref = isSafeHttpUrl(rawHref);
					if (safeHref !== null) {
						nodes.push({ type: 'link', label, href: safeHref });
					} else {
						pushText(nodes, input.slice(i, closeParen + 1));
					}
					i = closeParen + 1;
					continue;
				}
			}
		}

		pushText(nodes, input[i]);
		i += 1;
	}

	return nodes;
}

function isBlockStarter(line: string): boolean {
	return (
		HEADING_RE.test(line) ||
		FENCE_RE.test(line) ||
		line.startsWith('>') ||
		UNORDERED_ITEM_RE.test(line) ||
		ORDERED_ITEM_RE.test(line)
	);
}

export function parseMarkdownAst(markdown: string): MarkdownBlock[] {
	if (typeof markdown !== 'string' || markdown.trim().length === 0) {
		return [];
	}

	const lines = markdown.replace(/\r\n?/g, '\n').split('\n');
	const blocks: MarkdownBlock[] = [];
	let i = 0;

	while (i < lines.length) {
		const line = lines[i];

		if (line.trim() === '') {
			i += 1;
			continue;
		}

		const fenceMatch = line.match(FENCE_RE);
		if (fenceMatch) {
			const lang = fenceMatch[1]?.trim() || null;
			const codeLines: string[] = [];
			i += 1;
			while (i < lines.length && !/^```\s*$/.test(lines[i])) {
				codeLines.push(lines[i]);
				i += 1;
			}
			if (i < lines.length) {
				i += 1;
			}
			blocks.push({ type: 'code', lang, value: codeLines.join('\n') });
			continue;
		}

		const headingMatch = line.match(HEADING_RE);
		if (headingMatch) {
			const level = Math.min(4, Math.max(1, headingMatch[1].length)) as 1 | 2 | 3 | 4;
			blocks.push({
				type: 'heading',
				level,
				children: parseInlines(headingMatch[2].trim())
			});
			i += 1;
			continue;
		}

		if (line.startsWith('>')) {
			const quoteLines: string[] = [];
			while (i < lines.length && lines[i].startsWith('>')) {
				quoteLines.push(lines[i].replace(/^>\s?/, ''));
				i += 1;
			}
			blocks.push({
				type: 'blockquote',
				children: parseMarkdownAst(quoteLines.join('\n'))
			});
			continue;
		}

		const ulMatch = line.match(UNORDERED_ITEM_RE);
		if (ulMatch) {
			const items: MarkdownInline[][] = [];
			while (i < lines.length) {
				const m = lines[i].match(UNORDERED_ITEM_RE);
				if (!m) break;
				items.push(parseInlines(m[1].trim()));
				i += 1;
			}
			blocks.push({ type: 'list', ordered: false, items });
			continue;
		}

		const olMatch = line.match(ORDERED_ITEM_RE);
		if (olMatch) {
			const items: MarkdownInline[][] = [];
			while (i < lines.length) {
				const m = lines[i].match(ORDERED_ITEM_RE);
				if (!m) break;
				items.push(parseInlines(m[1].trim()));
				i += 1;
			}
			blocks.push({ type: 'list', ordered: true, items });
			continue;
		}

		const paraLines: string[] = [];
		while (i < lines.length && lines[i].trim() !== '' && !isBlockStarter(lines[i])) {
			paraLines.push(lines[i].trim());
			i += 1;
		}
		if (paraLines.length > 0) {
			blocks.push({
				type: 'paragraph',
				children: parseInlines(paraLines.join(' '))
			});
		}
	}

	return blocks;
}
