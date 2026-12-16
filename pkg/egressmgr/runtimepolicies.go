package egressmgr

import (
	"github.com/nirmata/runtime/api/v1alpha1"
	"github.com/nirmata/runtime/pkg/bpf/egressfilter"
	"github.com/nirmata/runtime/pkg/bpf/protofilter"
	"github.com/nirmata/runtime/pkg/compiler"
)

// trackableMode reports whether the manager has anything to do for a policy in
// this mode: enforce programs the maps, monitor only observes.
func trackableMode(mode string) bool {
	return mode == compiler.ModeEnforce || compiler.IsObserveMode(mode)
}

func (e *EgressManager) rpCreated(compiledRp *compiler.EvaluationResult) {
	e.logger.V(2).Info("runtime policy created", "uid", compiledRp.UID, "mode", compiledRp.Mode)
	if !trackableMode(compiledRp.Mode) {
		e.logger.V(2).Info("ignoring runtime policy with an unsupported mode", "uid", compiledRp.UID, "mode", compiledRp.Mode)
		return
	}
	e.rps[compiledRp.UID] = compiledRp
	e.recordTargetsCondition(compiledRp)

	matched := 0
	for podUid, pod := range e.pods {
		if !compiledRp.AppliesTo.Matches(pod.nsLabels, pod.labels) {
			continue
		}
		matched++
		e.logger.V(2).Info("new runtime policy matches existing pod", "uid", compiledRp.UID, "podUid", podUid)
		e.attachPolicy(podUid, pod, compiledRp)
	}

	e.recordCondition(compiledRp.UID, v1alpha1.PodsMatchedCondition(matched, e.clock()))
}

func (e *EgressManager) rpUpdated(compiledRp *compiler.EvaluationResult) {
	e.logger.V(2).Info("runtime policy updated", "uid", compiledRp.UID, "mode", compiledRp.Mode)
	if !trackableMode(compiledRp.Mode) {
		// the policy left every mode we act on: tear its programming down
		e.rpDeleted(compiledRp)
		return
	}
	currentRp, ok := e.rps[compiledRp.UID]
	if !ok {
		e.rpCreated(compiledRp)
		return
	}

	// a policy crossing the enforce/observe line changes what is programmed for
	// every matched pod, so rebuild rather than diff.
	if compiler.IsObserveMode(currentRp.Mode) != compiler.IsObserveMode(compiledRp.Mode) {
		e.logger.V(2).Info("runtime policy changed enforcement class, rebuilding",
			"uid", compiledRp.UID, "from", currentRp.Mode, "to", compiledRp.Mode)
		e.rpDeleted(currentRp)
		e.rpCreated(compiledRp)
		return
	}

	e.recordTargetsCondition(compiledRp)

	if compiler.IsObserveMode(compiledRp.Mode) {
		e.observeRpUpdated(compiledRp)
		return
	}

	// store the old ips because we may need to delete them from a pod's attachment
	// when the policy stops matching, whether or not the ips themselves changed
	oldIps := clonePair(currentRp.IPs)
	oldProtos := clonePair(currentRp.Protocols)

	toAddPair := currentRp.IPs.DiffPair(compiledRp.IPs)
	toRemovePair := compiledRp.IPs.DiffPair(currentRp.IPs)
	toAddProtoPair := currentRp.Protocols.DiffPair(compiledRp.Protocols)
	toRemoveProtoPair := compiledRp.Protocols.DiffPair(currentRp.Protocols)

	// the incoming policy update contains a deny "*"
	hasDefaultDeny := denyHasStar(toAddPair)
	// had default deny before, but doesn't anymore
	defaultDenyRemoved := denyHasStar(toRemovePair)
	hasProtoDefaultDeny := denyHasStar(toAddProtoPair)
	protoDefaultDenyRemoved := denyHasStar(toRemoveProtoPair)

	e.rps[compiledRp.UID] = compiledRp

	matched := 0
	for podUid, pod := range e.pods {
		rpMatches := compiledRp.AppliesTo.Matches(pod.nsLabels, pod.labels)
		if rpMatches {
			matched++
		}
		if _, attached := pod.attachedFilters[compiledRp.UID]; attached {
			pod.attachedFilters[compiledRp.UID] = compiledRp
			// there is no diff and rp still matches, do nothing
			hasDiff := toAddPair.HasEntries() || toRemovePair.HasEntries() ||
				toAddProtoPair.HasEntries() || toRemoveProtoPair.HasEntries()
			if !hasDiff && rpMatches {
				continue
			}

			if !rpMatches {
				e.logger.V(2).Info("runtime policy stopped matching pod, detaching", "uid", compiledRp.UID, "podUid", podUid)
				// the ips to remove are the ones this pod actually got programmed
				// with, not the incoming generation's
				e.detachPolicy(podUid, pod, compiledRp.UID, oldIps, oldProtos)
				continue
			}

			// rp matches and there is a diff. delete the old targets before adding
			// the new ones so a canonical-equivalent spelling change does not
			// delete an entry right after adding it.
			e.logger.V(2).Info("applying target diff for updated runtime policy", "uid", compiledRp.UID, "podUid", podUid,
				"toAddAllow", toAddPair.Allow, "toRemoveAllow", toRemovePair.Allow, "toAddDeny", toAddPair.Deny, "toRemoveDeny", toRemovePair.Deny,
				"toAddProtoAllow", toAddProtoPair.Allow, "toRemoveProtoAllow", toRemoveProtoPair.Allow,
				"toAddProtoDeny", toAddProtoPair.Deny, "toRemoveProtoDeny", toRemoveProtoPair.Deny)
			e.deleteIps(podUid, compiledRp.UID, pod, toRemovePair)
			e.addIps(podUid, compiledRp.UID, pod, toAddPair)
			e.deleteProtos(podUid, compiledRp.UID, pod, toRemoveProtoPair)
			e.addProtos(podUid, compiledRp.UID, pod, toAddProtoPair)

			// both operations are idempotent, so repeating them is harmless
			if hasDefaultDeny {
				pod.filter.SetFlagIdx(egressfilter.DEFAULT_DENY, true)
				pod.defaultDeny[compiledRp.UID] = struct{}{}
			} else if defaultDenyRemoved {
				delete(pod.defaultDeny, compiledRp.UID)
				if len(pod.defaultDeny) == 0 {
					pod.filter.SetFlagIdx(egressfilter.DEFAULT_DENY, false)
				}
			}
			if hasProtoDefaultDeny {
				pod.protoFilter.SetFlagIdx(protofilter.DEFAULT_DENY, true)
				pod.protoDefaultDeny[compiledRp.UID] = struct{}{}
			} else if protoDefaultDenyRemoved {
				delete(pod.protoDefaultDeny, compiledRp.UID)
				if len(pod.protoDefaultDeny) == 0 {
					pod.protoFilter.SetFlagIdx(protofilter.DEFAULT_DENY, false)
				}
			}
			continue
		}

		// the rp is not attached to that pod. add its ips if it matches
		if rpMatches {
			e.logger.V(2).Info("updated runtime policy newly matches pod", "uid", compiledRp.UID, "podUid", podUid)
			e.attachPolicy(podUid, pod, compiledRp)
		}
	}

	e.recordCondition(compiledRp.UID, v1alpha1.PodsMatchedCondition(matched, e.clock()))
}

// observeRpUpdated handles an update of a monitor policy. Nothing is ever
// programmed for those, so the only work is keeping the attachments in step with
// the target.
func (e *EgressManager) observeRpUpdated(compiledRp *compiler.EvaluationResult) {
	e.rps[compiledRp.UID] = compiledRp

	matched := 0
	for podUid, pod := range e.pods {
		matches := compiledRp.AppliesTo.Matches(pod.nsLabels, pod.labels)
		if matches {
			matched++
		}
		_, attached := pod.attachedFilters[compiledRp.UID]
		switch {
		case matches && !attached:
			e.logger.V(2).Info("updated observe-mode policy newly matches pod", "uid", compiledRp.UID, "podUid", podUid)
			e.attachPolicy(podUid, pod, compiledRp)
		case matches && attached:
			pod.attachedFilters[compiledRp.UID] = compiledRp
		case !matches && attached:
			e.logger.V(2).Info("observe-mode policy stopped matching pod, detaching", "uid", compiledRp.UID, "podUid", podUid)
			e.detachPolicy(podUid, pod, compiledRp.UID, nil, nil)
		}
	}

	e.recordCondition(compiledRp.UID, v1alpha1.PodsMatchedCondition(matched, e.clock()))
}

func (e *EgressManager) rpDeleted(compiledRp *compiler.EvaluationResult) {
	e.logger.V(2).Info("runtime policy deleted", "uid", compiledRp.UID)
	delete(e.rps, compiledRp.UID)
	for podUid, pod := range e.pods {
		att, ok := pod.attachedFilters[compiledRp.UID]
		if !ok {
			continue
		}
		e.logger.V(2).Info("removing deleted runtime policy from pod", "uid", compiledRp.UID, "podUid", podUid)
		e.detachPolicy(podUid, pod, compiledRp.UID, att.IPs, att.Protocols)
	}
}
