<?php

namespace App\Helpers;

class PermissionCategory
{
    /**
     * @param array<int, string> $actions
     */
    public function __construct(
        protected string $category,
        protected array $actions = [],
    ) {}

    /**
     * Get all full permission names in this category (e.g. ['users.view', 'users.create']).
     *
     * @return array<int, string>
     */
    public function all(): array
    {
        return array_map(
            fn (string $action) => "{$this->category}.{$action}",
            $this->actions
        );
    }

    /**
     * Get the full permission string for an action, or null if it does not exist.
     */
    public function get(string $action): ?string
    {
        if (in_array($action, $this->actions, true)) {
            return "{$this->category}.{$action}";
        }

        $kebab = PermissionHelper::toKebab($action);
        if (in_array($kebab, $this->actions, true)) {
            return "{$this->category}.{$kebab}";
        }

        $snake = str_replace('-', '_', $kebab);
        if (in_array($snake, $this->actions, true)) {
            return "{$this->category}.{$snake}";
        }

        return null;
    }

    /**
     * Allow property access like $category->view or $category->assignRoles.
     */
    public function __get(string $action): ?string
    {
        return $this->get($action);
    }
}
