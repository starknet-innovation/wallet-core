//! `snip12MerkleLayout` (the extension's `snip12-merkle.ts`): which pair of a merkle tree each leaf
//! is hashed in.

use crate::js::num::utf16_cmp;

struct Node {
    key: String,
    placed: Vec<(String, usize)>,
}

/// `snip12MerkleLayout`: each leaf's index in the payload and its group, in the order shown. The
/// library sorts the two children of a node and pads an odd one against `0x0`, so siblings are
/// ordered by content and a pair is one group.
pub(super) fn layout(keys: &[String]) -> Vec<(String, usize)> {
    let mut distinct: Vec<&String> = keys.iter().collect();
    distinct.sort_by(|a, b| utf16_cmp(a, b));
    distinct.dedup();
    let mut level: Vec<Node> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| Node {
            key: distinct
                .iter()
                .position(|d| *d == key)
                .unwrap_or(0)
                .to_string(),
            placed: vec![(String::new(), index)],
        })
        .collect();
    let mut labelled = false;
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut nodes = level.into_iter();
        while let Some(left) = nodes.next() {
            next.push(match nodes.next() {
                Some(right) => paired(left, right, labelled),
                None => Node {
                    key: format!("[{}]", left.key),
                    placed: left.placed,
                },
            });
        }
        level = next;
        labelled = true;
    }
    level.pop().map(|root| root.placed).unwrap_or_default()
}

fn paired(left: Node, right: Node, labelled: bool) -> Node {
    let (mut low, mut high) = if right.key < left.key {
        (right, left)
    } else {
        (left, right)
    };
    if labelled {
        low.placed
            .iter_mut()
            .for_each(|(group, _)| group.insert(0, 'a'));
        high.placed
            .iter_mut()
            .for_each(|(group, _)| group.insert(0, 'b'));
    }
    low.placed.extend(high.placed);
    Node {
        key: format!("({},{})", low.key, high.key),
        placed: low.placed,
    }
}
