package cluster

import "testing"

func TestCoordinatorInterfaceCompile(t *testing.T) {
	var _ Coordinator = (*PostgresCoordinator)(nil)
}
