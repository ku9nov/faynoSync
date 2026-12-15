package update

import (
	"testing"

	db "faynoSync/mongod"
	"faynoSync/server/webhooks"

	"github.com/stretchr/testify/assert"
)

// To verify: In publishTransitionEvent ignore the current value; the multi-file case
// reports the second file's "no change" over the first file's transition.
func TestPublishTransitionEvent(t *testing.T) {
	assert.Equal(t, webhooks.EventVersionPublished, publishTransitionEvent(db.VersionUpdate{PublishedBefore: false, PublishedAfter: true}, ""))
	assert.Equal(t, webhooks.EventVersionUnpublished, publishTransitionEvent(db.VersionUpdate{PublishedBefore: true, PublishedAfter: false}, ""))
	assert.Empty(t, publishTransitionEvent(db.VersionUpdate{PublishedBefore: true, PublishedAfter: true}, ""))
	assert.Empty(t, publishTransitionEvent(db.VersionUpdate{}, ""))
	assert.Equal(t, webhooks.EventVersionPublished, publishTransitionEvent(db.VersionUpdate{PublishedBefore: true, PublishedAfter: true}, webhooks.EventVersionPublished))
}
