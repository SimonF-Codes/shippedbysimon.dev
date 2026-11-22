// Everything you'd normally want to edit lives in this file.
// Lines marked TODO are drafts or placeholders; replace them with your own words.

export const site = {
  name: 'Simon F.',
  domain: 'shippedbysimon.dev',
  // TODO: one line that sits under your name on the home page.
  tagline: 'I build the tools I wish already existed, then ship them.',
  // TODO: rewrite in your own voice. Drafted from your public GitHub projects.
  intro: [
    "I'm a software developer who likes building things end to end: desktop apps, web apps and the developer tooling around them.",
    'Lately that means a chess trainer that learns from my own games, a visual firmware editor for my keyboard, and tooling for running many AI coding agents side by side.',
  ],
  // Interests shown as small tags on the home page.
  interests: ['TypeScript', 'React', 'Rust / Tauri', 'Developer tools', 'AI agents', 'Chess', 'Mechanical keyboards'],
  links: {
    github: 'https://github.com/SimonF-Codes',
    // TODO: add your LinkedIn URL, or leave null to hide it.
    linkedin: null as string | null,
    // TODO: set up email forwarding at Porkbun (free), then put the address here. null hides it.
    email: null as string | null,
  },
};

export type Project = {
  name: string;
  summary: string;
  details: string[];
  stack: string[];
  repo?: string;
  url?: string;
  status: 'Shipped' | 'In progress' | 'Contributor';
};

// Drafted from the READMEs of your public repos. Private repos are left out on purpose.
export const projects: Project[] = [
  {
    name: 'ChessEdu',
    summary: 'A personal chess trainer built on my own Chess.com history.',
    details: [
      'Pulls every game, runs Stockfish analysis on each one, and classifies blunders by opening, colour, time control and game phase.',
      'Coaching and puzzles come from my actual mistakes, with bots tuned just above my current level.',
    ],
    stack: ['Next.js', 'Postgres + pgvector', 'Drizzle', 'Stockfish', 'Claude API'],
    repo: 'https://github.com/SimonF-Codes/ChessEdu',
    status: 'In progress',
  },
  {
    name: 'QMK-Flasher',
    summary: 'A desktop app to design a keyboard layout and flash it in one click.',
    details: [
      'Replaces the export, patch, build and flash loop for the ZSA Moonlander with a visual editor and an in-app USB DFU flasher.',
      'Adds reactive lighting that keeps per-key colours, mirrored one-handed layers, macros, combos and OS-aware keys.',
    ],
    stack: ['Tauri v2', 'Rust', 'React 19', 'TypeScript', 'QMK'],
    repo: 'https://github.com/SimonF-Codes/QMK-Flasher',
    status: 'Shipped',
  },
  {
    name: 'Worktree Command Center',
    summary: 'Run many Claude Code sessions in parallel, each in its own git worktree.',
    details: [
      'An Electron app that tiles agent terminals in one view and coordinates them with shared locks and a live status board.',
      'My fork adds macOS support to the original Windows-first app.',
    ],
    stack: ['Electron', 'TypeScript', 'Git worktrees', 'Claude Code'],
    repo: 'https://github.com/SimonF-Codes/worktree-command-center',
    status: 'Contributor',
  },
];

// TODO: everything below is placeholder text. Replace it with your real history.
export const resume = {
  summary: 'TODO: two or three sentences on what you do and the kind of work you want next.',
  experience: [
    {
      role: 'TODO: Job title',
      org: 'TODO: Company',
      period: 'TODO: 2024 – Present',
      points: ['TODO: what you owned and what changed because of it.', 'TODO: a second result, with a number if you have one.'],
    },
  ],
  education: [{ school: 'TODO: School', detail: 'TODO: Degree, field', period: 'TODO: Year' }],
  skills: ['TypeScript', 'JavaScript', 'React', 'Next.js', 'Rust', 'Java', 'C#', 'Postgres', 'Electron', 'Tauri'],
  // Optional: drop a PDF in public/ (for example public/resume.pdf) and set this to '/resume.pdf'.
  pdf: null as string | null,
};
