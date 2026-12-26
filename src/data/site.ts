// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
// Everything you'd normally want to edit lives in this file.
// Lines marked TODO are drafts or placeholders; replace them with your own words.

export const site = {
  name: 'Simon Fridlyand',
  shortName: 'Simon',
  location: 'Brooklyn, NY',
  domain: 'shippedbysimon.dev',
  // What search engines and link previews show.
  description: 'Simon Fridlyand, a full-stack engineer in Brooklyn. Projects, résumé and the occasional write-up.',
  // TODO: rewrite in your own voice. Drafted from your public GitHub projects.
  intro: [
    "I'm a full-stack engineer building data platforms and apps for hedge funds and quantitative trading firms. Outside work I like building things end to end: desktop apps, web apps and the developer tooling around them.",
    'Lately that means a chess trainer that learns from my own games, a visual firmware editor for my keyboard, and tooling for running many AI coding agents side by side.',
  ],
  // Tags under "What I work with" on the home page.
  interests: ['Python', 'Rust', 'TypeScript', 'React', 'Spark & Databricks', 'AWS', 'PostgreSQL', 'AI agents'],
  // TODO: the "Off the clock" section on the home page. Add whatever you like here.
  offTheClock: [
    { icon: '♞\uFE0E', title: 'Chess', text: 'Playing on Chess.com, and building a trainer that turns my own blunders into puzzles.' },
    { icon: '⌨\uFE0E', title: 'Keyboards', text: 'Typing on a ZSA Moonlander with a layout I design and flash myself.' },
    { icon: '✦', title: 'Tinkering', text: 'Running too many Claude Code agents at once and seeing what breaks.' },
  ],
  links: {
    github: 'https://github.com/SimonF-Codes',
    linkedin: 'https://www.linkedin.com/in/simonfridlyand' as string | null,
    // A Porkbun forwarding address, so your personal inbox is never published.
    email: 'forwarding@shippedbysimon.dev' as string | null,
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

// From your latest résumé. Your phone number and personal email are left out
// on purpose; contact goes through the forwarding address.
export const resume = {
  summary:
    'Full-stack software engineer who has been building production data platforms and applications for hedge funds and quantitative trading firms since 2023. I take on complex, long-running work independently, working directly with trading, research and operations users to define the problem, make the technical call and ship carefully in live client environments.',
  experience: [
    {
      role: 'Full Stack Software Engineer',
      org: 'Codewilling Inc. · Manhattan, NY',
      period: 'Feb 2024 – Present',
      points: [
        'Lead a large-scale data migration for a major hedge fund client end to end: ETL pipelines in Python and Rust, schema design, query optimization, code review and validation of complex data movement.',
        'Build backend services and aggregation jobs on Databricks, Apache Spark and Delta Share that make data more usable for client research teams.',
        'Automate AWS infrastructure (Lambda, EC2, S3, IAM) with Terraform for client onboarding and custom business workflows.',
        'Own client-facing apps that hedge funds and quant traders use to manage cloud compute, monitor spend and control data access, from requirements through release.',
        'Work independently across 3–4 client environments at once: diagnose root causes in unfamiliar systems and drive fixes to production.',
        'Build reliability tooling for distributed Linux compute across Slurm, SGE and PBS/Torque, including job monitoring and bulk requeuing for large research workloads.',
        'Build MCP servers, agentic tooling and LLM integrations that automate engineering workflows, and lead adoption of AI-assisted development within financial-client security requirements.',
        'Own frontend development for the company’s main user-facing platform in React, TypeScript and Redux, and onboard and train new engineers.',
      ],
    },
    {
      role: 'Full Stack Development Intern',
      org: 'Codewilling Inc. · Manhattan, NY',
      period: 'Jun 2023 – Aug 2023',
      points: ['Built core client-facing product features in React, TypeScript and Node.js for a firm serving quantitative trading clients.'],
    },
  ],
  education: [{ school: 'Case Western Reserve University', detail: 'B.A. Computer Science, Minor in Biology', period: 'Dec 2023' }],
  skills: [
    { group: 'Data & cloud', items: ['Databricks', 'Apache Spark', 'Delta Share', 'AWS', 'Terraform', 'PostgreSQL', 'ETL & data migration', 'Pandas', 'NumPy'] },
    { group: 'Languages', items: ['Python', 'SQL', 'Rust', 'TypeScript', 'JavaScript', 'Java', 'Shell'] },
    { group: 'Frontend & backend', items: ['React', 'React Native', 'Redux', 'Tailwind CSS', 'Node.js', 'FastAPI', 'Django', 'Spring Boot', 'REST APIs', 'MongoDB'] },
    { group: 'Infrastructure', items: ['Docker', 'CI/CD', 'Git', 'Linux', 'Slurm / SGE / PBS'] },
    { group: 'AI & LLM engineering', items: ['MCP servers', 'Agentic workflows', 'LLM API integration', 'Claude Code', 'Cursor'] },
  ],
  // Optional: drop a PDF in public/ (for example public/resume.pdf) and set this to '/resume.pdf'.
  // Your current PDF has your phone number and email on it, so it isn't included.
  pdf: null as string | null,
};
