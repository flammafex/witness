//! Indexed RFC 9162 proof generation. Stored nodes are already leaf-domain-separated.
use anyhow::{ensure, Context};
use witness_core::merkle::{empty_root, hash_internal};

use crate::storage::Storage;

type Position = (u8, u64);

// Each requested range is an RFC subtree. Decompose only its uneven right
// fringe; complete aligned subtrees are fetched directly, never reconstructed.
#[derive(Debug)]
enum Tree {
    Node(usize),
    Fork(Box<Tree>, Box<Tree>),
}

fn split(size: u64) -> u64 {
    1 << (63 - (size - 1).leading_zeros())
}

fn tree(start: u64, size: u64, positions: &mut Vec<Position>) -> Tree {
    debug_assert!(size > 0);
    if size.is_power_of_two() && start & (size - 1) == 0 {
        let position = (size.trailing_zeros() as u8, start / size);
        let slot = positions
            .iter()
            .position(|p| *p == position)
            .unwrap_or_else(|| {
                positions.push(position);
                positions.len() - 1
            });
        Tree::Node(slot)
    } else {
        let k = split(size);
        Tree::Fork(
            Box::new(tree(start, k, positions)),
            Box::new(tree(start + k, size - k, positions)),
        )
    }
}

fn evaluate(tree: &Tree, nodes: &[[u8; 32]]) -> anyhow::Result<[u8; 32]> {
    match tree {
        Tree::Node(slot) => nodes
            .get(*slot)
            .copied()
            .context("Missing indexed log node"),
        Tree::Fork(left, right) => Ok(hash_internal(
            &evaluate(left, nodes)?,
            &evaluate(right, nodes)?,
        )),
    }
}

fn inclusion_ranges(start: u64, index: u64, size: u64, out: &mut Vec<(u64, u64)>) {
    if size == 1 {
        return;
    }
    let k = split(size);
    if index < k {
        inclusion_ranges(start, index, k, out);
        out.push((start + k, size - k));
    } else {
        inclusion_ranges(start + k, index - k, size - k, out);
        out.push((start, k));
    }
}

fn consistency_ranges(
    start: u64,
    first: u64,
    second: u64,
    implicit: bool,
    out: &mut Vec<(u64, u64)>,
) {
    if first == second {
        if !implicit {
            out.push((start, second));
        }
        return;
    }
    let k = split(second);
    if first <= k {
        consistency_ranges(start, first, k, implicit, out);
        out.push((start + k, second - k));
    } else {
        consistency_ranges(start + k, first - k, second - k, false, out);
        out.push((start, k));
    }
}

fn inclusion_plan(index: u64, size: u64) -> anyhow::Result<Vec<(u64, u64)>> {
    ensure!(index < size, "Invalid inclusion proof bounds");
    let mut ranges = Vec::new();
    inclusion_ranges(0, index, size, &mut ranges);
    Ok(ranges)
}

fn consistency_plan(first: u64, second: u64) -> anyhow::Result<Vec<(u64, u64)>> {
    ensure!(
        first > 0 && first <= second,
        "Invalid consistency proof bounds"
    );
    let mut ranges = Vec::new();
    consistency_ranges(0, first, second, true, &mut ranges);
    Ok(ranges)
}

async fn read(
    storage: &Storage,
    network_id: &str,
    ranges: &[(u64, u64)],
) -> anyhow::Result<Vec<[u8; 32]>> {
    let mut positions = Vec::new();
    let trees: Vec<_> = ranges
        .iter()
        .map(|&(start, size)| tree(start, size, &mut positions))
        .collect();
    if positions.is_empty() {
        return Ok(Vec::new());
    }
    let nodes = storage.log_nodes(network_id, &positions).await?;
    ensure!(
        nodes.len() == positions.len(),
        "Incomplete indexed log nodes"
    );
    trees.iter().map(|t| evaluate(t, &nodes)).collect()
}

pub(crate) async fn root(
    storage: &Storage,
    network_id: &str,
    size: u64,
) -> anyhow::Result<[u8; 32]> {
    if size == 0 {
        return Ok(empty_root());
    }
    Ok(read(storage, network_id, &[(0, size)]).await?[0])
}

pub(crate) async fn inclusion(
    storage: &Storage,
    network_id: &str,
    leaf_index: u64,
    size: u64,
) -> anyhow::Result<Vec<[u8; 32]>> {
    let plan = inclusion_plan(leaf_index, size)?;
    available(storage, network_id, size).await?;
    read(storage, network_id, &plan).await
}

pub(crate) async fn consistency(
    storage: &Storage,
    network_id: &str,
    first: u64,
    second: u64,
) -> anyhow::Result<Vec<[u8; 32]>> {
    let plan = consistency_plan(first, second)?;
    available(storage, network_id, second).await?;
    read(storage, network_id, &plan).await
}

// Even an empty proof (a singleton inclusion or equal-size consistency)
// must refer to an existing closed prefix.
async fn available(storage: &Storage, network_id: &str, size: u64) -> anyhow::Result<()> {
    let tip = storage
        .log_tip(network_id)
        .await?
        .context("Missing closed log")?;
    ensure!(size <= tip.0, "Proof size exceeds the closed log");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use witness_core::merkle::{consistency_path, inclusion_path, merkle_tree_hash};

    fn indexed(leaves: &[[u8; 32]], ranges: &[(u64, u64)]) -> Vec<[u8; 32]> {
        let mut positions = Vec::new();
        let trees: Vec<_> = ranges
            .iter()
            .map(|&(start, size)| tree(start, size, &mut positions))
            .collect();
        assert!(positions.len() <= 128);
        let nodes: Vec<_> = positions
            .iter()
            .map(|&(height, index)| {
                let width = 1usize << height;
                let start = index as usize * width;
                merkle_tree_hash(&leaves[start..start + width])
            })
            .collect();
        trees.iter().map(|t| evaluate(t, &nodes).unwrap()).collect()
    }

    #[test]
    fn indexed_proofs_match_reference() {
        for size in (1..=40).chain([63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513]) {
            let leaves: Vec<[u8; 32]> = (0..size)
                .map(|i: usize| {
                    let mut leaf = [0; 32];
                    leaf[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    leaf
                })
                .collect();
            assert_eq!(
                indexed(&leaves, &[(0, size as u64)])[0],
                merkle_tree_hash(&leaves)
            );
            // Exhaust small trees; sample both sides of tile and subtree
            // boundaries in larger ones without repeatedly hashing every leaf.
            let mut indices: Vec<_> = if size <= 40 {
                (0..size).collect()
            } else {
                [0, 1, size / 2 - 1, size / 2, 254, 255, 256, 257, size - 1]
                    .into_iter()
                    .filter(|&index| index < size)
                    .collect()
            };
            indices.sort_unstable();
            indices.dedup();
            for index in indices {
                assert_eq!(
                    indexed(&leaves, &inclusion_plan(index as u64, size as u64).unwrap()),
                    inclusion_path(index, &leaves).unwrap()
                );
                let first = index + 1;
                assert_eq!(
                    indexed(
                        &leaves,
                        &consistency_plan(first as u64, size as u64).unwrap()
                    ),
                    consistency_path(first, &leaves).unwrap()
                );
            }
        }
    }

    #[test]
    fn invalid_bounds_and_missing_nodes() {
        assert!(inclusion_plan(0, 0).is_err());
        assert!(inclusion_plan(5, 5).is_err());
        assert!(consistency_plan(0, 1).is_err());
        assert!(consistency_plan(0, 0).is_err());
        assert!(consistency_plan(2, 1).is_err());
        assert!(consistency_plan(7, 7).unwrap().is_empty());
        assert!(evaluate(&Tree::Node(0), &[]).is_err());
    }

    #[tokio::test]
    async fn missing_log_rejects_nonempty_roots_and_empty_proofs() {
        let storage = Storage::new("sqlite::memory:").await.unwrap();
        storage.migrate().await.unwrap();
        assert_eq!(root(&storage, "missing", 0).await.unwrap(), empty_root());
        assert!(root(&storage, "missing", 1).await.is_err());
        assert!(inclusion(&storage, "missing", 0, 1).await.is_err());
        assert!(consistency(&storage, "missing", 1, 1).await.is_err());
    }

    #[test]
    fn plans_handle_full_u64_range_without_scanning() {
        for size in [1, i64::MAX as u64 - 1, i64::MAX as u64, 1 << 63, u64::MAX] {
            let mut positions = Vec::new();
            tree(0, size, &mut positions);
            assert!(positions.len() <= 64);
            for index in [0, size - 1] {
                let mut positions = Vec::new();
                for (start, count) in inclusion_plan(index, size).unwrap() {
                    tree(start, count, &mut positions);
                }
                assert!(positions.len() <= 128);
            }
            for first in [1, size / 2 + 1, size] {
                let mut positions = Vec::new();
                for (start, count) in consistency_plan(first, size).unwrap() {
                    tree(start, count, &mut positions);
                }
                assert!(positions.len() <= 128);
            }
        }
    }
}
