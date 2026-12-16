<?php

namespace App\Http\Controllers\Dashboard;

use App\Http\Controllers\BaseController;
use App\Http\Requests\JobTitleRequest;
use App\Http\Resources\JobTitleResource;
use App\Models\JobTitle;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Inertia\Inertia;

class JobTitleController extends BaseController
{
    public function __construct()
    {
        parent::__construct();
    }

    /**
     * Display a listing of the resource.
     */
    public function index(Request $request)
    {
        $this->authorize('viewAny', JobTitle::class);
        $request->validate([
            'search' => 'nullable|string|max:255',
            'status' => 'nullable|in:all,active,inactive',
        ]);

        $isActiveFilter = match ($request->input('status')) {
            'active' => true,
            'inactive' => false,
            default => null,
        };

        $jobTitles = JobTitle::search($request->input('search'), ['title', 'description'])
            ->filterBy('is_active', $isActiveFilter)
            ->latest()
            ->paginate($this->perPage)
            ->withQueryString();

        $jobTitlesCollection = JobTitleResource::collection($jobTitles);

        return Inertia::render('dashboard/job-titles/index', [
            'jobTitles' => $jobTitlesCollection,
        ]);
    }

    /**
     * Store a newly created resource in storage.
     */
    public function store(JobTitleRequest $request)
    {
        $this->authorize('create', JobTitle::class);
        $data = $request->validated();
        $data['slug'] = generateScopedUniqueIdentifier(JobTitle::class, Auth::user()->active_company_id, $data['title']);
        JobTitle::create($data);

        return back()->with('success', __('job_titles.flash.created'));
    }

    /**
     * Update the specified resource in storage.
     */
    public function update(JobTitleRequest $request, JobTitle $jobTitle)
    {
        $this->authorize('update', $jobTitle);
        $data = $request->validated();
        if ($jobTitle->title !== $data['title']) {
            $data['slug'] = generateScopedUniqueIdentifier(JobTitle::class, Auth::user()->active_company_id, $data['title']);
        }
        $jobTitle->update($data);

        return back()->with('success', __('job_titles.flash.updated'));
    }

    /**
     * Remove the specified resource from storage.
     */
    public function destroy(JobTitle $jobTitle)
    {
        $this->authorize('delete', $jobTitle);
        $jobTitle->delete();

        return back()->with('success', __('job_titles.flash.deleted'));
    }
}
