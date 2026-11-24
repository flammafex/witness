//! RFC 4998 §4.2 hash trees with sorted-pair parents.

use sha2::{Digest as _, Sha256};

use crate::{sha256, Digest, EvidenceError, Result};

/// A batch tree over 32-byte leaf hashes, in insertion order.
#[derive(Debug, Clone)]
pub struct HashTree {
    // Nonempty levels, from the leaves to the single root, inclusive.
    levels: Vec<Vec<Digest>>,
}

impl HashTree {
    /// Build a tree. Fails on an empty leaf list.
    pub fn build(leaves: &[Digest]) -> Result<Self> {
        if leaves.is_empty() {
            return Err(EvidenceError::InvalidTree("empty batch".into()));
        }

        let mut levels = vec![leaves.to_vec()];
        while let Some(level) = levels.last().filter(|level| level.len() > 1) {
            let parents = level
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => hash_pair(left, right),
                    // An unpaired node is promoted, not duplicated or rehashed.
                    [unpaired] => *unpaired,
                    _ => unreachable!("chunks(2) yields one or two nodes"),
                })
                .collect();
            levels.push(parents);
        }
        Ok(Self { levels })
    }

    /// The root hash. For a single leaf, the leaf itself.
    pub fn root(&self) -> Digest {
        self.levels.last().expect("nonempty tree")[0]
    }

    /// The reduced hash tree (RFC 4998 `reducedHashtree` lists) for leaf
    /// `index`: the first list holds only the leaf, each later list only
    /// the partner at the next level, levels without a partner omitted.
    pub fn reduced(&self, mut index: usize) -> Result<Vec<Vec<Digest>>> {
        let leaf = self.levels[0]
            .get(index)
            .ok_or_else(|| EvidenceError::InvalidTree("leaf index out of bounds".into()))?;
        let mut path = vec![vec![*leaf]];

        for level in &self.levels[..self.levels.len() - 1] {
            if let Some(partner) = level.get(index ^ 1) {
                path.push(vec![*partner]);
            }
            index /= 2;
        }
        Ok(path)
    }
}

/// Recompute the root from a leaf hash and its reduced hash tree exactly as
/// DSS 6.5.1 does: each list plus the previously computed hash is sorted in
/// binary ascending order, concatenated, and hashed; a single value passes
/// through. The first list must contain only the given leaf.
pub fn root_from_reduced(leaf: &Digest, reduced: &[Vec<Digest>]) -> Result<Digest> {
    let Some((first, levels)) = reduced.split_first() else {
        return Err(EvidenceError::InvalidTree("empty reduced hash tree".into()));
    };
    if first.as_slice() != [*leaf] {
        return Err(EvidenceError::InvalidTree(
            "first list must contain only the expected leaf".into(),
        ));
    }

    let mut computed = *leaf;
    for level in levels {
        computed = match level.as_slice() {
            [] => computed,
            [partner] => hash_pair(&computed, partner),
            partners => {
                let mut group = partners.to_vec();
                group.push(computed);
                group.sort_unstable();
                let mut hasher = Sha256::new();
                for digest in group {
                    hasher.update(digest);
                }
                hasher.finalize().into()
            }
        };
    }
    Ok(computed)
}

fn hash_pair(a: &Digest, b: &Digest) -> Digest {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut pair = [0; 64];
    pair[..32].copy_from_slice(first);
    pair[32..].copy_from_slice(second);
    sha256(&pair)
}
