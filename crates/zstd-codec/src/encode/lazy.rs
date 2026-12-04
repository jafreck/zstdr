//! Internal interface for the greedy and lazy match finders.

use super::MatchState;

/// Log2 of the number of entries per dedicated dictionary search bucket.
pub(super) const LAZY_DDSS_BUCKET_LOG: u32 = 2;
pub(super) const ROW_HASH_TAG_BITS: u32 = 8;

// The index arguments are logical positions in the match state's window.
pub(super) type InsertAndFindFirstIndex = fn(&mut MatchState, u32) -> u32;
pub(super) type RowUpdate = fn(&mut MatchState, u32);
pub(super) type LoadDedicatedDictionary = fn(&mut MatchState, u32);

// Resolve the aliases at the selector, where the implementation module is in
// scope. All four strategies are enabled in the scalar build profile.
macro_rules! lazy_block_compressor {
    ($implementation:ident, $strategy:expr, $dictionary:expr, $row:expr) => {{
        use $crate::encode::{BlockCompressor, DictionaryMode, Strategy};

        let compressor: Option<BlockCompressor> = match ($strategy, $dictionary, $row) {
            (Strategy::Greedy, DictionaryMode::None, false) => {
                Some($implementation::compress_block_greedy)
            }
            (Strategy::Greedy, DictionaryMode::None, true) => {
                Some($implementation::compress_block_greedy_row)
            }
            (Strategy::Greedy, DictionaryMode::External, false) => {
                Some($implementation::compress_block_greedy_ext_dict)
            }
            (Strategy::Greedy, DictionaryMode::External, true) => {
                Some($implementation::compress_block_greedy_ext_dict_row)
            }
            (Strategy::Greedy, DictionaryMode::Attached, false) => {
                Some($implementation::compress_block_greedy_dict_match_state)
            }
            (Strategy::Greedy, DictionaryMode::Attached, true) => {
                Some($implementation::compress_block_greedy_dict_match_state_row)
            }
            (Strategy::Greedy, DictionaryMode::DedicatedSearch, false) => {
                Some($implementation::compress_block_greedy_dedicated_dict_search)
            }
            (Strategy::Greedy, DictionaryMode::DedicatedSearch, true) => {
                Some($implementation::compress_block_greedy_dedicated_dict_search_row)
            }

            (Strategy::Lazy, DictionaryMode::None, false) => {
                Some($implementation::compress_block_lazy)
            }
            (Strategy::Lazy, DictionaryMode::None, true) => {
                Some($implementation::compress_block_lazy_row)
            }
            (Strategy::Lazy, DictionaryMode::External, false) => {
                Some($implementation::compress_block_lazy_ext_dict)
            }
            (Strategy::Lazy, DictionaryMode::External, true) => {
                Some($implementation::compress_block_lazy_ext_dict_row)
            }
            (Strategy::Lazy, DictionaryMode::Attached, false) => {
                Some($implementation::compress_block_lazy_dict_match_state)
            }
            (Strategy::Lazy, DictionaryMode::Attached, true) => {
                Some($implementation::compress_block_lazy_dict_match_state_row)
            }
            (Strategy::Lazy, DictionaryMode::DedicatedSearch, false) => {
                Some($implementation::compress_block_lazy_dedicated_dict_search)
            }
            (Strategy::Lazy, DictionaryMode::DedicatedSearch, true) => {
                Some($implementation::compress_block_lazy_dedicated_dict_search_row)
            }

            (Strategy::Lazy2, DictionaryMode::None, false) => {
                Some($implementation::compress_block_lazy2)
            }
            (Strategy::Lazy2, DictionaryMode::None, true) => {
                Some($implementation::compress_block_lazy2_row)
            }
            (Strategy::Lazy2, DictionaryMode::External, false) => {
                Some($implementation::compress_block_lazy2_ext_dict)
            }
            (Strategy::Lazy2, DictionaryMode::External, true) => {
                Some($implementation::compress_block_lazy2_ext_dict_row)
            }
            (Strategy::Lazy2, DictionaryMode::Attached, false) => {
                Some($implementation::compress_block_lazy2_dict_match_state)
            }
            (Strategy::Lazy2, DictionaryMode::Attached, true) => {
                Some($implementation::compress_block_lazy2_dict_match_state_row)
            }
            (Strategy::Lazy2, DictionaryMode::DedicatedSearch, false) => {
                Some($implementation::compress_block_lazy2_dedicated_dict_search)
            }
            (Strategy::Lazy2, DictionaryMode::DedicatedSearch, true) => {
                Some($implementation::compress_block_lazy2_dedicated_dict_search_row)
            }

            (Strategy::BtLazy2, DictionaryMode::None, false) => {
                Some($implementation::compress_block_btlazy2)
            }
            (Strategy::BtLazy2, DictionaryMode::External, false) => {
                Some($implementation::compress_block_btlazy2_ext_dict)
            }
            (Strategy::BtLazy2, DictionaryMode::Attached, false) => {
                Some($implementation::compress_block_btlazy2_dict_match_state)
            }
            _ => None,
        };
        compressor
    }};
}

pub(super) use lazy_block_compressor;

#[cfg(test)]
mod tests {
    use super::super::{BlockCompressor, DictionaryMode, SequenceStore, Strategy};
    use super::*;
    use crate::{CompressionParameters, Result};

    #[allow(non_upper_case_globals)]
    mod implementation {
        use super::*;

        fn selected<const ID: usize>(
            _: &mut MatchState,
            _: &mut SequenceStore,
            _: &mut [u32; 3],
            _: &[u8],
        ) -> Result<usize> {
            Ok(ID)
        }

        macro_rules! callbacks {
            ($($name:ident = $id:literal),+ $(,)?) => {
                $(pub(super) const $name: BlockCompressor = selected::<$id>;)+
            };
        }

        callbacks! {
            compress_block_greedy = 1,
            compress_block_greedy_row = 2,
            compress_block_greedy_dict_match_state = 3,
            compress_block_greedy_dict_match_state_row = 4,
            compress_block_greedy_ext_dict = 0,
            compress_block_greedy_ext_dict_row = 0,
            compress_block_greedy_dedicated_dict_search = 0,
            compress_block_greedy_dedicated_dict_search_row = 0,
            compress_block_lazy = 0,
            compress_block_lazy_row = 0,
            compress_block_lazy_ext_dict = 0,
            compress_block_lazy_ext_dict_row = 0,
            compress_block_lazy_dict_match_state = 0,
            compress_block_lazy_dict_match_state_row = 0,
            compress_block_lazy_dedicated_dict_search = 0,
            compress_block_lazy_dedicated_dict_search_row = 0,
            compress_block_lazy2 = 0,
            compress_block_lazy2_row = 0,
            compress_block_lazy2_ext_dict = 0,
            compress_block_lazy2_ext_dict_row = 0,
            compress_block_lazy2_dict_match_state = 0,
            compress_block_lazy2_dict_match_state_row = 0,
            compress_block_lazy2_dedicated_dict_search = 0,
            compress_block_lazy2_dedicated_dict_search_row = 0,
            compress_block_btlazy2 = 0,
            compress_block_btlazy2_ext_dict = 0,
            compress_block_btlazy2_dict_match_state = 0,
        }
    }

    #[test]
    fn greedy_dispatch_selects_row_and_attached_dictionary_callbacks() {
        let mut state = MatchState {
            window: Default::default(),
            loaded_dictionary_end: None,
            next_to_update: 0,
            hash_log3: 0,
            row_hash_log: 0,
            tags: Vec::new(),
            hash_cache: Default::default(),
            hash_salt: 0,
            hash_salt_entropy: 0,
            hash_table: Vec::new(),
            hash_table3: Vec::new(),
            chain_table: Vec::new(),
            force_non_contiguous: false,
            dedicated_dictionary_search: false,
            optimal: None,
            dictionary_match_state: None,
            parameters: CompressionParameters::for_level(3, None, 0),
            ldm_sequences: None,
            prefetch_dictionary_tables: false,
            lazy_skipping: false,
        };
        for (dictionary, row, expected) in [
            (DictionaryMode::None, false, 1),
            (DictionaryMode::None, true, 2),
            (DictionaryMode::Attached, false, 3),
            (DictionaryMode::Attached, true, 4),
        ] {
            let compress = lazy_block_compressor!(implementation, Strategy::Greedy, dictionary, row)
                .expect("greedy route");
            assert_eq!(
                compress(&mut state, &mut SequenceStore::default(), &mut [1, 4, 8], b""),
                Ok(expected)
            );
        }
        assert!(
            lazy_block_compressor!(implementation, Strategy::Fast, DictionaryMode::None, false)
                .is_none()
        );
    }
}
