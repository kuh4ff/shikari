package h06_graphql

import "testing"

// Batch11 H06: benign auth mutations (tokenRefresh,
// updatePassword own-account) must not inflate introspection
// to Medium; admin/delete/role mutations still do.
func TestBatch11SensitiveMutationNames(t *testing.T) {
	for _, benign := range []string{"tokenRefresh", "refreshToken", "updatePassword", "createOrder", "updateProfile"} {
		if isSensitiveMutation(benign) {
			t.Errorf("%s must not be sensitive", benign)
		}
	}
	for _, sens := range []string{"deleteUser", "adminCreateUser", "setRole", "grantAdmin", "impersonateUser", "refundPayment"} {
		if !isSensitiveMutation(sens) {
			t.Errorf("%s must be sensitive", sens)
		}
	}
}
