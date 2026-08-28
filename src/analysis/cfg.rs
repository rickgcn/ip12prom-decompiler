use std::collections::{BTreeMap, BTreeSet};

use crate::address::VirtualAddress;
use crate::analysis::discovery::DiscoveryResult;
use crate::analysis::{BasicBlock, ControlFlowEdge, EdgeKind, Function};
use crate::annotations::AnnotationFile;
use crate::mips::Flow;

pub(super) fn build(
    discovered: &DiscoveryResult,
    annotations: &AnnotationFile,
    resolved_targets: &BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
) -> (Vec<BasicBlock>, Vec<Function>) {
    let leaders = collect_leaders(discovered, resolved_targets);
    let mut blocks: Vec<BasicBlock> = leaders
        .iter()
        .filter(|leader| discovered.instructions.contains_key(leader))
        .map(|leader| build_block(*leader, &leaders, discovered, resolved_targets))
        .collect();
    blocks.sort_by_key(|block| block.start);
    let functions = build_functions(&blocks, discovered, annotations);
    (blocks, functions)
}

pub(super) fn assign_function_membership(blocks: &mut [BasicBlock], functions: &[Function]) {
    let memberships: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>> = functions
        .iter()
        .flat_map(|function| {
            function
                .blocks
                .iter()
                .map(move |block| (*block, function.entry))
        })
        .fold(BTreeMap::new(), |mut memberships, (block, function)| {
            memberships.entry(block).or_default().insert(function);
            memberships
        });
    for block in blocks {
        block.functions = memberships
            .get(&block.start)
            .map_or_else(Vec::new, |entries| entries.iter().copied().collect());
    }
}

fn collect_leaders(
    discovered: &DiscoveryResult,
    resolved_targets: &BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
) -> BTreeSet<VirtualAddress> {
    let mut leaders = discovered.roots.clone();
    leaders.extend(discovered.entries.keys().copied());
    let mut previous = None;
    for (address, instruction) in &discovered.instructions {
        if previous.is_none_or(|previous: VirtualAddress| previous.wrapping_add(4) != *address) {
            leaders.insert(*address);
        }
        if instruction.flow.has_delay_slot() {
            leaders.insert(address.wrapping_add(8));
        }
        if let Some(target) = instruction.flow.direct_target() {
            leaders.insert(target);
        }
        if let Some(targets) = resolved_targets.get(address) {
            leaders.extend(targets);
        }
        previous = Some(*address);
    }
    leaders
}

fn build_block(
    start: VirtualAddress,
    leaders: &BTreeSet<VirtualAddress>,
    discovered: &DiscoveryResult,
    resolved_targets: &BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
) -> BasicBlock {
    let mut addresses = Vec::new();
    let mut current = start;
    let successors;
    loop {
        let Some(instruction) = discovered.instructions.get(&current) else {
            successors = Vec::new();
            break;
        };
        addresses.push(current);
        if instruction.flow.has_delay_slot() {
            let delay = current.wrapping_add(4);
            if discovered.instructions.contains_key(&delay) {
                addresses.push(delay);
            }
            successors = flow_successors(instruction, resolved_targets);
            break;
        }
        if matches!(instruction.flow, Flow::Exception) {
            successors = Vec::new();
            break;
        }
        let next = current.wrapping_add(4);
        if !discovered.instructions.contains_key(&next) {
            successors = Vec::new();
            break;
        }
        if leaders.contains(&next) {
            successors = vec![ControlFlowEdge {
                kind: EdgeKind::FallThrough,
                target: next,
            }];
            break;
        }
        current = next;
    }
    let end = addresses.last().copied().unwrap_or(start).wrapping_add(4);
    BasicBlock {
        start,
        end,
        instructions: addresses,
        successors,
        functions: Vec::new(),
    }
}

fn flow_successors(
    instruction: &crate::mips::DecodedInstruction,
    resolved_targets: &BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
) -> Vec<ControlFlowEdge> {
    let mut successors = match &instruction.flow {
        Flow::Conditional { target, link } => {
            if *link {
                vec![
                    ControlFlowEdge {
                        kind: EdgeKind::Call,
                        target: *target,
                    },
                    ControlFlowEdge {
                        kind: EdgeKind::CallReturn,
                        target: instruction.address.wrapping_add(8),
                    },
                ]
            } else {
                vec![
                    ControlFlowEdge {
                        kind: EdgeKind::BranchTaken,
                        target: *target,
                    },
                    ControlFlowEdge {
                        kind: EdgeKind::FallThrough,
                        target: instruction.address.wrapping_add(8),
                    },
                ]
            }
        }
        Flow::DirectJump { target } => vec![ControlFlowEdge {
            kind: EdgeKind::Jump,
            target: *target,
        }],
        Flow::DirectCall { target } => vec![
            ControlFlowEdge {
                kind: EdgeKind::Call,
                target: *target,
            },
            ControlFlowEdge {
                kind: EdgeKind::CallReturn,
                target: instruction.address.wrapping_add(8),
            },
        ],
        Flow::IndirectJump { .. } => resolved_targets
            .get(&instruction.address)
            .into_iter()
            .flatten()
            .map(|target| ControlFlowEdge {
                kind: EdgeKind::Jump,
                target: *target,
            })
            .collect(),
        Flow::IndirectCall { .. } => {
            let mut edges: Vec<ControlFlowEdge> = resolved_targets
                .get(&instruction.address)
                .into_iter()
                .flatten()
                .map(|target| ControlFlowEdge {
                    kind: EdgeKind::Call,
                    target: *target,
                })
                .collect();
            edges.push(ControlFlowEdge {
                kind: EdgeKind::CallReturn,
                target: instruction.address.wrapping_add(8),
            });
            edges
        }
        Flow::Sequential | Flow::Exception => Vec::new(),
    };
    successors.sort();
    successors.dedup();
    successors
}

fn build_functions(
    blocks: &[BasicBlock],
    discovered: &DiscoveryResult,
    annotations: &AnnotationFile,
) -> Vec<Function> {
    let by_start: BTreeMap<VirtualAddress, &BasicBlock> =
        blocks.iter().map(|block| (block.start, block)).collect();
    discovered
        .entries
        .keys()
        .map(|entry| {
            let mut members = BTreeSet::new();
            let mut pending = BTreeSet::from([*entry]);
            while let Some(address) = pending.pop_first() {
                let Some(block) = by_start.get(&address) else {
                    continue;
                };
                if !members.insert(address) {
                    continue;
                }
                for edge in &block.successors {
                    if edge.kind != EdgeKind::Call {
                        pending.insert(edge.target);
                    }
                }
            }
            let annotation = annotations
                .functions
                .iter()
                .find(|function| function.address == *entry);
            Function {
                entry: *entry,
                name: annotation.and_then(|function| function.name.clone()),
                description: annotation.and_then(|function| function.description.clone()),
                blocks: members.into_iter().collect(),
            }
        })
        .collect()
}
