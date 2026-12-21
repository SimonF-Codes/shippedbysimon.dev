// Copyright (c) 2026 Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.
// SPDX-License-Identifier: LicenseRef-Proprietary
//
// The Terms of Access that every visitor accepts before anything behind a password
// opens (the blog, the demos, private projects and the design museum). The terms page
// (/terms/), the agree box on each lock screen and the gate all read this file.
//
// To change the terms: edit the sections, bump `version` and set `effective`.
// Everyone is then asked to accept again before their next unlock, and the gate
// (gate/src/worker.js, TERMS_VERSION) must be given the same version.
// Draft in plain language, not legal advice: have a lawyer review it.

export const terms = {
  version: '1',
  effective: '2026-12-21',
  path: '/terms/',
  owner: 'Simon Fridlyand',
  title: 'Terms of Access for private content',
  /** The words next to the box on every lock screen. */
  agreeLabel:
    'I have read and agree to the Terms of Access. I won’t copy, reuse, reverse engineer or share anything behind this password.',
  sections: [
    {
      heading: 'What these terms cover',
      body: [
        'These terms cover everything on shippedbysimon.dev that needs a password or key to open, and everything that opens once you unlock it: private demos, private projects, the design museum, private writing, and the code, designs, images, text and data inside them. These terms call all of that “Private Content”.',
      ],
    },
    {
      heading: 'How you agree',
      body: [
        'You agree to these terms by ticking the box on the lock screen and pressing Unlock. If you don’t agree, don’t unlock. If you unlock on behalf of a company or other organization, you agree for it too and confirm you’re allowed to.',
      ],
    },
    {
      heading: 'Who owns it',
      body: [
        'Simon Fridlyand owns the Private Content, including its source code, structure, designs, layouts, visual style, text, images and the way they’re put together. It is protected by copyright and other laws. All rights are reserved. Unlocking it doesn’t transfer any ownership or give you any license except the limited review access below.',
        'This applies even if the Private Content was made for, shown to or discussed with you or your company. Nothing is yours unless a separate written agreement, signed by Simon, says so.',
      ],
    },
    {
      heading: 'What you may do',
      body: [
        'You may view and try the Private Content in your web browser, only to review it and to discuss working with Simon. This permission is personal to you, can’t be transferred, and ends when Simon withdraws it or the content is taken down.',
      ],
    },
    {
      heading: 'What you may not do',
      list: [
        'Copy, download or save the code, designs, images or data, except what your browser does on its own to show the page.',
        'Reverse engineer, decompile or decrypt the Private Content outside the page, or try to get its source code.',
        'Scrape it, or use bots, crawlers, AI tools or other automated tools to copy, extract or analyze it.',
        'Use its code, designs, layouts, features or ideas as expressed here to build, or have anyone else build, anything similar.',
        'Share, publish, sell, license or give it to anyone else, or let anyone else use your password.',
        'Remove, cover or change any copyright, license or ownership notice.',
        'Get around the password or any other access control, including by guessing passwords.',
      ],
    },
    {
      heading: 'Keep it confidential',
      body: [
        'Treat the Private Content and your password as confidential. Show it only to people in your own organization who need to review it, and make sure they follow these terms too.',
      ],
    },
    {
      heading: 'Records of your agreement and access',
      body: [
        'When you agree, your browser keeps a note of which version of these terms you accepted and when. When the site’s access checks are on, each unlock may also be recorded with the time, the terms version you accepted, an approximate location, your network and your browser. Passwords are never recorded.',
      ],
    },
    {
      heading: 'Access can end at any time',
      body: [
        'Simon may change or withdraw any password, or take any Private Content down, at any time and without notice. The sections on what you may not do and on confidentiality keep applying after your access ends.',
      ],
    },
    {
      heading: 'Shown as is',
      body: [
        'Private Content is a preview for review. It may be unfinished, use sample data or change without notice. It is provided as is, without any promise that it works or is fit for any purpose, and to the extent the law allows, Simon isn’t liable for any loss from using it.',
      ],
    },
    {
      heading: 'If these terms are broken',
      body: [
        'Using the Private Content in a way these terms don’t allow ends your permission straight away. It may also infringe Simon’s copyright. Simon may take action to stop it, including asking a court for an order to stop the use and for damages, and may ask a host or platform to take copied material down.',
      ],
    },
    {
      heading: 'Changes to these terms',
      body: [
        'If these terms change, the new version gets a new number and date on this page, and you’ll be asked to accept it before your next unlock.',
      ],
    },
    {
      heading: 'Governing law',
      body: [
        'These terms are governed by the laws of the State of New York and the federal laws of the United States. Any dispute about them goes to the state or federal courts in New York, New York.',
      ],
    },
  ],
} as const;

/** "December 21, 2026" for the effective date. */
export const effectiveLabel = new Date(`${terms.effective}T00:00:00Z`).toLocaleDateString('en-US', {
  timeZone: 'UTC',
  month: 'long',
  day: 'numeric',
  year: 'numeric',
});
