<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations.
     */
    public function up(): void
    {
        Schema::table('companies', function (Blueprint $table) {
            $table->unsignedTinyInteger('onboarding_step')->default(1)->after('is_active');
            $table->timestamp('onboarding_completed_at')->nullable()->after('onboarding_step');
            $table->foreignId('created_by')->nullable()->after('onboarding_completed_at')->constrained('users')->nullOnDelete();

            $table->index('onboarding_completed_at');
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('companies', function (Blueprint $table) {
            $table->dropIndex(['onboarding_completed_at']);
            $table->dropConstrainedForeignId('created_by');
            $table->dropColumn(['onboarding_step', 'onboarding_completed_at']);
        });
    }
};
