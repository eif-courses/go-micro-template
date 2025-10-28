package templates

import (
	"fmt"
)

// Helper function to format integers
func formatInt(n int) string {
	return fmt.Sprintf("%d", n)
}

// Helper function to count users by role
func countByRole(users []User, role string) int {
	count := 0
	for _, user := range users {
		if user.Role == role {
			count++
		}
	}
	return count
}

// Helper function to get role badge class
func getRoleBadgeClass(role string) string {
	switch role {
	case RoleAdmin:
		return "badge-admin"
	case "moderator":
		return "badge-moderator"
	case RoleUser:
		return "badge-user"
	default:
		return "badge-user"
	}
}

// Helper function to get role display name
func getRoleDisplayName(role string) string {
	switch role {
	case RoleAdmin:
		return "Administrator"
	case "moderator":
		return "Moderator"
	case RoleUser:
		return "User"
	default:
		return role
	}
}
