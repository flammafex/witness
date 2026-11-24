use witness_evidence::{sha256, tree::root_from_reduced, Digest, HashTree};

#[test]
fn every_leaf_recomputes_the_root_for_batches_up_to_seventeen() {
    let leaves: Vec<_> = (0_u8..17).map(|n| sha256(&[n])).collect();
    for size in 1..=leaves.len() {
        let batch = &leaves[..size];
        let tree = HashTree::build(batch).unwrap();
        assert_eq!(tree.root(), reference_root(batch), "batch size {size}");
        for (index, leaf) in batch.iter().enumerate() {
            let path = tree.reduced(index).unwrap();
            assert_eq!(path[0], [*leaf]);
            assert!(path.iter().all(|level| level.len() == 1));
            assert_eq!(
                root_from_reduced(leaf, &path).unwrap(),
                tree.root(),
                "batch size {size}, leaf {index}",
            );
        }
        assert!(tree.reduced(size).is_err());
    }
}

// Independent recursive root: the left subtree is always the greatest
// power of two strictly smaller than the batch.
fn reference_root(leaves: &[Digest]) -> Digest {
    if let [leaf] = leaves {
        return *leaf;
    }
    let split = leaves.len().next_power_of_two() / 2;
    let mut children = [
        reference_root(&leaves[..split]),
        reference_root(&leaves[split..]),
    ];
    children.sort();
    sha256(&children.concat())
}

#[test]
fn odd_leaf_path_omits_promotion_levels() {
    let mut leaves = [[3; 32], [1; 32], [2; 32], [4; 32], [0; 32]];
    let tree = HashTree::build(&leaves).unwrap();
    assert_eq!(
        tree.reduced(4).unwrap(),
        [vec![leaves[4]], vec![reference_root(&leaves[..4])]],
    );
    leaves.swap(0, 1);
    assert_eq!(tree.root(), HashTree::build(&leaves).unwrap().root());
    leaves.swap(0, 2);
    assert_ne!(tree.root(), HashTree::build(&leaves).unwrap().root());
}

#[test]
fn singleton_is_not_rehashed_and_first_list_must_name_only_its_leaf() {
    let leaf = [1; 32];
    let other = [2; 32];
    let tree = HashTree::build(&[leaf]).unwrap();
    assert_eq!(tree.root(), leaf);
    assert_eq!(tree.reduced(0).unwrap(), [vec![leaf]]);
    assert_eq!(root_from_reduced(&leaf, &[vec![leaf]]).unwrap(), leaf);
    assert!(root_from_reduced(&leaf, &[]).is_err());
    assert!(root_from_reduced(&leaf, &[vec![]]).is_err());
    assert!(root_from_reduced(&leaf, &[vec![other]]).is_err());
    assert!(root_from_reduced(&leaf, &[vec![leaf, other]]).is_err());
    assert!(HashTree::build(&[]).is_err());
}

#[test]
fn dss_digest_groups_sort_all_hashes_and_pass_through_singletons() {
    let [low, leaf, high] = [[0; 32], [1; 32], [255; 32]];
    let reduced = [vec![leaf], vec![], vec![high, low], vec![]];
    assert_eq!(
        root_from_reduced(&leaf, &reduced).unwrap(),
        sha256(&[low, leaf, high].concat()),
    );
}
