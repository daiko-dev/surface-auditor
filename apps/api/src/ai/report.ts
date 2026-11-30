export class LlmConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LlmConfigError';
  }
}

export async function generateExecutiveReport(report: unknown): Promise<string> {
  const apiKey = process.env.LLM_API_KEY?.trim();
  if (!apiKey) {
    throw new LlmConfigError(
      'LLM_API_KEY no está configurada en el servidor. Configura LLM_API_KEY y LLM_API_URL en .env para habilitar el análisis con IA.'
    );
  }

  const apiUrl =
    process.env.LLM_API_URL?.trim() || 'https://api.groq.com/openai/v1/chat/completions';
  const model = process.env.LLM_MODEL?.trim() || 'llama-3.3-70b-versatile';

  const systemPrompt = `Eres un arquitecto de ciberseguridad Blue Team senior.
Analiza el JSON de telemetría pasiva OSINT de un dominio y redacta un informe ejecutivo técnico en español, en formato Markdown limpio.
Estructura obligatoria:
1. **Resumen Ejecutivo**: Estado general de exposición, nivel de riesgo y postura defensiva.
2. **Top 3 Riesgos Críticos**: Priorizados por impacto real (spoofing de correo, cabeceras ausentes, fuga de stack o superficie de subdominios).
3. **Plan de Remediación Accionable**: Comandos exactos, registros DNS (SPF/DMARC) o directivas de cabeceras HTTP (Nginx/Cloudflare) listas para copiar y aplicar.`;

  const response = await fetch(apiUrl, {
    method: 'POST',
    signal: AbortSignal.timeout(25000),
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`
    },
    body: JSON.stringify({
      model,
      temperature: 0.2,
      messages: [
        { role: 'system', content: systemPrompt },
        {
          role: 'user',
          content: `Genera el informe Blue Team para este escaneo:\n\n${JSON.stringify(report, null, 2)}`
        }
      ]
    })
  });

  if (!response.ok) {
    const errText = await response.text().catch(() => '');
    throw new Error(`Error del proveedor LLM (${response.status}): ${errText.slice(0, 200)}`);
  }

  const data = (await response.json()) as {
    choices?: Array<{ message?: { content?: string } }>;
  };

  const content = data.choices?.[0]?.message?.content?.trim();
  if (!content) {
    throw new Error('El modelo de lenguaje devolvió una respuesta vacía.');
  }

  return content;
}
