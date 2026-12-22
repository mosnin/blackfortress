// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { detectLicenseText, isPermissive, isStrongCopyleft } from "../../src/license/detect.js";

const GPL3_HEAD = "                    GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n\n Everyone is permitted to copy and distribute verbatim copies\n";
const GPL3_SECTION13 = "\n  13. Use with the GNU Affero General Public License.\n";

test("detects license families by their own phrases", () => {
  const rows: [string, string | undefined][] = [
    ["MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software", "MIT"],
    ["                                 Apache License\n                           Version 2.0, January 2004\n", "Apache-2.0"],
    [GPL3_HEAD + "lots of text".repeat(100) + GPL3_SECTION13, "GPL-3.0-only"],
    ["                    GNU AFFERO GENERAL PUBLIC LICENSE\n                       Version 3, 19 November 2007\n", "AGPL-3.0-only"],
    ["GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999\n", "LGPL-2.1-only"],
    ["GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\n", "GPL-2.0-only"],
    ["Mozilla Public License Version 2.0\n==================================\n", "MPL-2.0"],
    ["Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.", "ISC"],
    ["Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted.\n\nTHE SOFTWARE IS PROVIDED AS IS", "0BSD"],
    ["This is free and unencumbered software released into the public domain.", "Unlicense"],
    ["Redistribution and use in source and binary forms, with or without modification, are permitted provided that...\n3. Neither the name of the copyright holder nor the names", "BSD-3-Clause"],
    ["Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met: 1. ... 2. ...", "BSD-2-Clause"],
    ["// SPDX-License-Identifier: Apache-2.0 OR MIT\n", "Apache-2.0 OR MIT"],
    ["MIT\n", "MIT"],
    ["ISC License\n", "ISC"],
    ["All rights reserved. Do not copy. ".repeat(10), undefined],
    ["", undefined],
  ];
  for (const [text, expected] of rows) assert.equal(detectLicenseText(text), expected, text.slice(0, 60));
});

test("classification helpers", () => {
  assert.equal(isPermissive("MIT"), true);
  assert.equal(isPermissive("MPL-2.0"), false);
  assert.equal(isStrongCopyleft("GPL-3.0-or-later"), true);
  assert.equal(isStrongCopyleft("AGPL-3.0-only"), true);
  assert.equal(isStrongCopyleft("LGPL-2.1-only"), false);
});
