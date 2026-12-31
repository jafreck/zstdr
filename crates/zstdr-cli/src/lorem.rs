/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under both the BSD-style license (found in the
 * LICENSE file in the root directory of the original Zstandard source tree)
 * and the GPLv2 (found in the COPYING file in that tree).
 * You may select, at your option, one of the above-listed licenses.
 */

const WORD_MAX_SIZE: usize = 20;
#[rustfmt::skip]
const WORDS: &[&str] = &[
    "lorem",        "ipsum",      "dolor",       "sit",          "amet",
    "consectetur",  "adipiscing", "elit",        "sed",          "do",
    "eiusmod",      "tempor",     "incididunt",  "ut",           "labore",
    "et",           "dolore",     "magna",       "aliqua",       "dis",
    "lectus",       "vestibulum", "mattis",      "ullamcorper",  "velit",
    "commodo",      "a",          "lacus",       "arcu",         "magnis",
    "parturient",   "montes",     "nascetur",    "ridiculus",    "mus",
    "mauris",       "nulla",      "malesuada",   "pellentesque", "eget",
    "gravida",      "in",         "dictum",      "non",          "erat",
    "nam",          "voluptat",   "maecenas",    "blandit",      "aliquam",
    "etiam",        "enim",       "lobortis",    "scelerisque",  "fermentum",
    "dui",          "faucibus",   "ornare",      "at",           "elementum",
    "eu",           "facilisis",  "odio",        "morbi",        "quis",
    "eros",         "donec",      "ac",          "orci",         "purus",
    "turpis",       "cursus",     "leo",         "vel",          "porta",
    "consequat",    "interdum",   "varius",      "vulputate",    "aliquet",
    "pharetra",     "nunc",       "auctor",      "urna",         "id",
    "metus",        "viverra",    "nibh",        "cras",         "mi",
    "unde",         "omnis",      "iste",        "natus",        "error",
    "perspiciatis", "voluptatem", "accusantium", "doloremque",   "laudantium",
    "totam",        "rem",        "aperiam",     "eaque",        "ipsa",
    "quae",         "ab",         "illo",        "inventore",    "veritatis",
    "quasi",        "architecto", "beatae",      "vitae",        "dicta",
    "sunt",         "explicabo",  "nemo",        "ipsam",        "quia",
    "voluptas",     "aspernatur", "aut",         "odit",         "fugit",
    "consequuntur", "magni",      "dolores",     "eos",          "qui",
    "ratione",      "sequi",      "nesciunt",    "neque",        "porro",
    "quisquam",     "est",        "dolorem",     "adipisci",     "numquam",
    "eius",         "modi",       "tempora",     "incidunt",     "magnam",
    "quaerat",      "ad",         "minima",      "veniam",       "nostrum",
    "ullam",        "corporis",   "suscipit",    "laboriosam",   "nisi",
    "aliquid",      "ex",         "ea",          "commodi",      "consequatur",
    "autem",        "eum",        "iure",        "voluptate",    "esse",
    "quam",         "nihil",      "molestiae",   "illum",        "fugiat",
    "quo",          "pariatur",   "vero",        "accusamus",    "iusto",
    "dignissimos",  "ducimus",    "blanditiis",  "praesentium",  "voluptatum",
    "deleniti",     "atque",      "corrupti",    "quos",         "quas",
    "molestias",    "excepturi",  "sint",        "occaecati",    "cupiditate",
    "provident",    "similique",  "culpa",       "officia",      "deserunt",
    "mollitia",     "animi",      "laborum",     "dolorum",      "fuga",
    "harum",        "quidem",     "rerum",       "facilis",      "expedita",
    "distinctio",   "libero",     "tempore",     "cum",          "soluta",
    "nobis",        "eligendi",   "optio",       "cumque",       "impedit",
    "minus",        "quod",       "maxime",      "placeat",      "facere",
    "possimus",     "assumenda",  "repellendus", "temporibus",   "quibusdam",
    "officiis",     "debitis",    "saepe",       "eveniet",      "voluptates",
    "repudiandae",  "recusandae", "itaque",      "earum",        "hic",
    "tenetur",      "sapiente",   "delectus",    "reiciendis",   "cillum",
    "maiores",      "alias",      "perferendis", "doloribus",    "asperiores",
    "repellat",     "minim",      "nostrud",     "exercitation", "ullamco",
    "laboris",      "aliquip",    "duis",        "aute",         "irure",
];
const WORD_COUNT: usize = WORDS.len();
const WEIGHTS: &[usize] = &[0, 8, 6, 4, 3, 2];
const WEIGHT_COUNT: usize = WEIGHTS.len();

const DISTRIB_SIZE_MAX: usize = 650;
const DISTRIB_COUNT: usize = count_freqs();
static DISTRIB: [usize; DISTRIB_COUNT] = init_word_distrib();

const fn word_weight(word: &str) -> usize {
    let len = word.len();
    assert!(len < WORD_MAX_SIZE);
    WEIGHTS[if len < WEIGHT_COUNT {
        len
    } else {
        WEIGHT_COUNT - 1
    }]
}

const fn count_freqs() -> usize {
    let mut total = 0;
    let mut word = 0;
    while word < WORD_COUNT {
        total += word_weight(WORDS[word]);
        word += 1;
    }
    assert!(total <= DISTRIB_SIZE_MAX);
    total
}

const fn init_word_distrib() -> [usize; DISTRIB_COUNT] {
    let mut distrib = [0; DISTRIB_COUNT];
    let mut next = 0;
    let mut word = 0;
    while word < WORD_COUNT {
        let end = next + word_weight(WORDS[word]);
        while next < end {
            distrib[next] = word;
            next += 1;
        }
        word += 1;
    }
    distrib
}

struct Generator<'a> {
    dst: &'a mut [u8],
    written: usize,
    seed: u32,
}

impl Generator<'_> {
    fn lorem_rand(&mut self, range: u32) -> u32 {
        self.seed = (self.seed.wrapping_mul(2_654_435_761) ^ 2_246_822_519).rotate_left(13);
        ((u64::from(self.seed) * u64::from(range)) >> 32) as u32
    }

    fn write_last_characters(&mut self) {
        let tail = &mut self.dst[self.written..];
        if let Some((first, rest)) = tail.split_first_mut() {
            *first = b'.';
            if let Some((last, middle)) = rest.split_last_mut() {
                middle.fill(b' ');
                *last = b'\n';
            }
        }
        self.written = self.dst.len();
    }

    fn generate_word(&mut self, word: &str, separator: &[u8], uppercase: bool) {
        let len = word.len() + separator.len();
        if len > self.dst.len() - self.written {
            self.write_last_characters();
            return;
        }

        let end = self.written + len;
        let (word_dst, separator_dst) = self.dst[self.written..end].split_at_mut(word.len());
        word_dst.copy_from_slice(word.as_bytes());
        if uppercase {
            word_dst[0].make_ascii_uppercase();
        }
        separator_dst.copy_from_slice(separator);
        self.written = end;
    }

    fn about(&mut self, target: u32) -> u32 {
        self.lorem_rand(target) + self.lorem_rand(target) + 1
    }

    fn generate_sentence(&mut self, word_count: u32) {
        let comma = self.about(9);
        let second_comma = comma + self.about(7);
        let ending = if self.lorem_rand(11) == 7 {
            b"? "
        } else {
            b". "
        };
        for i in 0..word_count {
            let word_id = DISTRIB[self.lorem_rand(DISTRIB_COUNT as u32) as usize];
            let separator: &[u8] = if i == word_count - 1 {
                ending
            } else if i == comma || i == second_comma {
                b", "
            } else {
                b" "
            };
            self.generate_word(WORDS[word_id], separator, i == 0);
        }
    }

    fn generate_paragraph(&mut self, sentence_count: u32) {
        for _ in 0..sentence_count {
            let words = self.about(11);
            self.generate_sentence(words);
        }
        let newlines = (self.dst.len() - self.written).min(2);
        self.dst[self.written..self.written + newlines].fill(b'\n');
        self.written += newlines;
    }

    fn generate_first_sentence(&mut self) {
        for (i, &word) in WORDS[..19].iter().enumerate() {
            let separator: &[u8] = match i {
                4 | 7 => b", ",
                18 => b". ",
                _ => b" ",
            };
            self.generate_word(word, separator, i == 0);
        }
    }
}

/// Writes the optional fixed opening and either fills `dst` or adds one random
/// paragraph at most. Returns the length of the written prefix.
pub fn gen_block(dst: &mut [u8], seed: u32, first: bool, fill: bool) -> usize {
    debug_assert!(dst.len() < i32::MAX as usize);
    let mut generator = Generator {
        dst,
        written: 0,
        seed,
    };
    if first {
        generator.generate_first_sentence();
    }
    while generator.written < generator.dst.len() {
        let sentences = generator.about(7);
        generator.generate_paragraph(sentences);
        if !fill {
            break;
        }
    }
    generator.written
}

/// Fills `dst` with seeded text beginning with the fixed opening sentence.
pub fn gen_buffer(dst: &mut [u8], seed: u32) {
    gen_block(dst, seed, true, true);
}
