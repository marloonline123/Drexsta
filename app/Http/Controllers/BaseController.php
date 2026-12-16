<?php

namespace App\Http\Controllers;

use Illuminate\Foundation\Auth\Access\AuthorizesRequests;

class BaseController extends Controller
{
    use AuthorizesRequests;

    protected int $perPage = 12;

    public function __construct()
    {
        $this->perPage = (int) config('app.pagination_per_page', 12);
    }
}
