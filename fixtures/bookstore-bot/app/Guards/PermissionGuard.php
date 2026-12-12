<?php
namespace App\Guards;

class PermissionGuard {
    public function requirePermission(string $permission, array $userRoles): void {
        if (!in_array($permission, $userRoles, true)) {
            throw new \RuntimeException(__('errors.unauthorized'));
        }
    }
}
