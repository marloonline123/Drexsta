<?php

use Illuminate\Database\Eloquent\SoftDeletes;

/**
 * Normalize a string into an identifier (URL slug, username, code, etc.).
 */
function normalizeIdentifier(?string $string, string $separator = '-'): string
{
    if (is_null($string) || $string === '') {
        return '';
    }

    $string = (string) $string;
    $string = trim($string);
    $string = mb_strtolower($string, 'UTF-8');

    // Replace common punctuation and unsafe characters with separator
    $string = preg_replace('/[\/\\\\?#[\]@!$&\'()*+,;=.%^~`<>|"]/u', $separator, $string);

    // Keep all unicode letters, numbers, dashes, underscores, and spaces
    $string = preg_replace('/[^\p{L}\p{N}\s_-]+/u', '', $string);

    // Replace Arabic-specific variants (optional normalization)
    $string = str_replace(
        ['أ', 'إ', 'آ', 'ة', 'ء', 'ئ', 'ؤ'],
        ['ا', 'ا', 'ا', 'ه', 'ا', 'ى', 'و'],
        $string
    );

    // Replace multiple spaces/hyphens with a single space
    $string = preg_replace('/[\s\-]+/', ' ', $string);

    // Convert spaces/underscores to separator
    $string = preg_replace('/[\s_]/', $separator, $string);

    // Trim leading/trailing separators
    $string = trim($string, $separator);

    // Ensure result is not just separators
    if ($string === '' || preg_match('/^[' . preg_quote($separator, '/') . ']+$/', $string)) {
        return '';
    }

    return $string;
}

/**
 * Generate a globally unique identifier (slug, username, etc.) for a model column.
 *
 * @param class-string<\Illuminate\Database\Eloquent\Model> $modelClass
 */
function generateUniqueIdentifier(
    string $modelClass,
    string $source,
    string $column = 'slug',
    string $separator = '-',
    ?int $ignoreId = null,
    string $fallback = 'item',
    bool $withoutGlobalScopes = true
): string {
    $base = normalizeIdentifier($source, $separator) ?: $fallback;
    $value = $base;
    $counter = 1;
    $usesSoftDeletes = in_array(SoftDeletes::class, class_uses_recursive($modelClass), true);

    while (
        $modelClass::query()
            ->when($withoutGlobalScopes, fn ($q) => $q->withoutGlobalScopes())
            ->when($usesSoftDeletes, fn ($q) => $q->withTrashed())
            ->where($column, $value)
            ->when($ignoreId, fn ($q) => $q->where('id', '!=', $ignoreId))
            ->exists()
    ) {
        $counter++;
        $value = "{$base}{$separator}{$counter}";
    }

    return $value;
}

/**
 * Generate a scoped unique identifier (e.g., per company_id) for a model column.
 *
 * @param class-string<\Illuminate\Database\Eloquent\Model> $modelClass
 */
function generateScopedUniqueIdentifier(
    string $modelClass,
    int|string $scopeValue,
    string $source,
    string $column = 'slug',
    string $scopeColumn = 'company_id',
    string $separator = '-',
    ?int $ignoreId = null,
    string $fallback = 'item',
    bool $withoutGlobalScopes = true
): string {
    $base = normalizeIdentifier($source, $separator) ?: $fallback;
    $value = $base;
    $counter = 1;
    $usesSoftDeletes = in_array(SoftDeletes::class, class_uses_recursive($modelClass), true);

    while (
        $modelClass::query()
            ->when($withoutGlobalScopes, fn ($q) => $q->withoutGlobalScopes())
            ->when($usesSoftDeletes, fn ($q) => $q->withTrashed())
            ->where($scopeColumn, $scopeValue)
            ->where($column, $value)
            ->when($ignoreId, fn ($q) => $q->where('id', '!=', $ignoreId))
            ->exists()
    ) {
        $counter++;
        $value = "{$base}{$separator}{$counter}";
    }

    return $value;
}
