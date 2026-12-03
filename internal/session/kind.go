// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package session

import "github.com/TOSSI-Foundation/tossi-mcx/internal/arbiter"

// Kind is a call's kind (TS 24.379): who is in it, who may talk, and when it ends.
type Kind uint8

const (
	// Chat is a chat group call: members join and leave by themselves; it ends when the last one leaves.
	Chat Kind = iota
	// Prearranged is a pre-arranged group call: the server invites the group's members, who answer by themselves
	// (automatic commencement); it ends after the hang time with nobody talking.
	Prearranged
	// Broadcast is a broadcast group call: the server invites the group, only the initiator talks, and the call
	// ends when they stop talking.
	Broadcast
	// Private is a private call: two users; it ends when either leaves, or after the hang time.
	Private
)

func (k Kind) String() string {
	switch k {
	case Prearranged:
		return "prearranged"
	case Broadcast:
		return "broadcast"
	case Private:
		return "private"
	}
	return "chat"
}

// Urgency is a call's level. An emergency or imminent peril call gets the emergency or imminent peril Floor
// Indicator, its initiator a floor priority that takes the floor from anyone of a lower one.
type Urgency uint8

const (
	Normal Urgency = iota
	ImminentPeril
	Emergency
)

func (u Urgency) String() string {
	switch u {
	case ImminentPeril:
		return "imminent-peril"
	case Emergency:
		return "emergency"
	}
	return "normal"
}

// Floor priorities (TS 24.380 allows 0-255; these are this server's levels). The arbiter's default is 1.
const (
	PriorityImminentPeril uint8 = 14
	PriorityEmergency     uint8 = 15
)

// priority is the floor priority the server gives a call's initiator.
func (u Urgency) priority() uint8 {
	switch u {
	case Emergency:
		return PriorityEmergency
	case ImminentPeril:
		return PriorityImminentPeril
	}
	return 0
}

// preempt is the level at or above which a request takes the floor: urgent calls only.
func (u Urgency) preempt() uint8 {
	if u == Normal {
		return 0
	}
	return PriorityImminentPeril
}

// indicator is the Floor Indicator for a call of kind k and urgency u (TS 24.380 table 8.2.3.15-2).
func indicator(k Kind, u Urgency) uint16 {
	v := arbiter.IndicatorNormal
	if k == Broadcast {
		v |= arbiter.IndicatorBroadcast
	}
	switch u {
	case Emergency:
		v |= arbiter.IndicatorEmergency
	case ImminentPeril:
		v |= arbiter.IndicatorImminentPeril
	}
	return v
}

func urgencyOf(i Info) Urgency {
	switch {
	case i.Emergency:
		return Emergency
	case i.ImminentPeril:
		return ImminentPeril
	}
	return Normal
}
