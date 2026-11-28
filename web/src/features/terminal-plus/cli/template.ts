// CLI library command templates: "diagnose sniffer packet {interface} '{filter}' 4".

export interface TemplateParam {
  name: string;
  /** Default value from "{name=default}". */
  def?: string;
}

const PARAM = /\{([A-Za-z_][\w.-]*)(?:=([^}]*))?\}/g;

/** Unique parameters in order of first appearance. */
export function templateParams(template: string): TemplateParam[] {
  const out: TemplateParam[] = [];
  const seen = new Set<string>();
  for (const m of template.matchAll(PARAM)) {
    const name = m[1]!;
    if (seen.has(name)) continue;
    seen.add(name);
    out.push(m[2] !== undefined ? { name, def: m[2] } : { name });
  }
  return out;
}

/** Fill placeholders; `missing` lists params without a value (left as-is in text). */
export function fillTemplate(template: string, values: Record<string, string>): { text: string; missing: string[] } {
  const missing = new Set<string>();
  const text = template.replace(PARAM, (whole, name: string, def: string | undefined) => {
    const v = values[name] ?? def;
    if (v === undefined || v === '') {
      missing.add(name);
      return whole;
    }
    return v;
  });
  return { text, missing: [...missing] };
}

/** Rejects values that would smuggle extra lines/commands into a single-line template. */
export function validParamValue(v: string): boolean {
  return !/[\r\n\x00-\x08\x0b-\x1f\x7f]/.test(v);
}
