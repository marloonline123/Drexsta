<?php

namespace App\Helpers {

    class PermissionHelper
    {
        /**
         * Get the helper, a category, or a single 'category.action' permission string.
         */
        public static function get(?string $target = null): self|PermissionCategory|string|null
        {
            if ($target === null) {
                return new self();
            }

            if (str_contains($target, '.')) {
                [$category, $action] = explode('.', $target, 2);

                return self::category($category)?->get($action);
            }

            return self::category($target);
        }

        /**
         * Get a category helper (supports kebab-case, camelCase, or snake_case).
         */
        public static function category(string $name): ?PermissionCategory
        {
            $key = self::toKebab($name);
            $actions = self::config()[$key] ?? null;

            return is_array($actions) ? new PermissionCategory($key, $actions) : null;
        }

        /**
         * Get a flat list of all configured permissions.
         *
         * @return array<int, string>
         */
        public static function all(): array
        {
            $permissions = [];

            foreach (self::config() as $category => $actions) {
                foreach ($actions as $action) {
                    $permissions[] = "{$category}.{$action}";
                }
            }

            return $permissions;
        }

        /**
         * Get all permission category names.
         *
         * @return array<int, string>
         */
        public static function categories(): array
        {
            return array_keys(self::config());
        }

        /**
         * Check if a full 'category.action' permission exists in config.
         */
        public static function exists(string $permission): bool
        {
            return self::get($permission) !== null;
        }

        /**
         * Convert camelCase or snake_case to kebab-case (e.g. jobTitles -> job-titles).
         */
        public static function toKebab(string $name): string
        {
            return strtolower((string) preg_replace('/(?<!^)[A-Z]/', '-$0', str_replace('_', '-', $name)));
        }

        public function __get(string $name): ?PermissionCategory
        {
            return self::category($name);
        }

        public static function __callStatic(string $name, array $arguments): ?PermissionCategory
        {
            return self::category($name);
        }

        /**
         * @return array<string, array<int, string>>
         */
        protected static function config(): array
        {
            return config('permissions', []);
        }
    }
}

namespace {

    use App\Helpers\PermissionCategory;
    use App\Helpers\PermissionHelper;

    if (! function_exists('system_permissions')) {
        /**
         * Access configured permissions.
         *
         * Examples:
         *   system_permissions()->users->view        // 'users.view'
         *   system_permissions('users')->view        // 'users.view'
         *   system_permissions('users.view')         // 'users.view'
         *   system_permissions()->jobTitles->create  // 'job-titles.create'
         *   system_permissions('users')->all()       // ['users.view', ...]
         *   system_permissions()->all()              // ['users.view', ..., 'payment-methods.delete']
         */
        function system_permissions(?string $target = null): PermissionHelper|PermissionCategory|string|null
        {
            return PermissionHelper::get($target);
        }
    }
}
