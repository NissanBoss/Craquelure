export interface FuzzOptions {
  time?: number;
  out?: string;
  jobs?: number;
  seed?: number;
  timeout?: number;
  against?: string | string[];
  dict?: string | string[];
  corpus?: string | string[];
  args?: string[];
  verbose?: boolean;
}

export interface Finding {
  id: string;
  category: string;
  signature: string;
  reproduces: 'clean' | 'warm' | 'no' | 'fatal';
  mode: string;
  message?: string;
  hex: string;
  reported?: string | false;
  foundAt: string;
}

export interface FuzzResult {
  out: string;
  findings: Finding[];
  fresh: Finding[];
}

export declare function fuzz(target: string | { auto: string }, options?: FuzzOptions): Promise<FuzzResult>;
