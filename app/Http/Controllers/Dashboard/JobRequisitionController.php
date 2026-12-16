<?php

namespace App\Http\Controllers\Dashboard;

use App\Enums\JobPostingStatus;
use App\Events\JobRequisitionCreated;
use App\Http\Controllers\BaseController;
use App\Http\Requests\JobRequisitionRequest;
use App\Http\Resources\JobRequisitionResource;
use App\Models\Department;
use App\Models\JobPosting;
use App\Models\JobRequisition;
use App\Models\JobTitle;
use Inertia\Inertia;

class JobRequisitionController extends BaseController
{
    public function __construct()
    {
        parent::__construct();
    }

    /**
     * Display a listing of the job requisitions.
     */
    public function index()
    {
        $this->authorize('viewAny', JobRequisition::class);
        $requisitions = JobRequisition::with(['department', 'jobTitle', 'requester'])
            ->latest()
            ->paginate($this->perPage)
            ->withQueryString();

        $departments = Department::all();
        $jobTitles = JobTitle::all();

        return Inertia::render('dashboard/job-requisitions/index', [
            'requisitions' => JobRequisitionResource::collection($requisitions),
            'departments' => $departments,
            'jobTitles' => $jobTitles,
        ]);
    }

    /**
     * Show the form for creating a new job requisition.
     */
    public function create()
    {
        $this->authorize('create', JobRequisition::class);
        $company = request()->user()->activeCompany;

        $departments = Department::all();
        $jobTitles = JobTitle::all();

        return Inertia::render('dashboard/job-requisitions/create', [
            'departments' => $departments,
            'jobTitles' => $jobTitles,
            'employmentTypes' => $company?->employmentTypes,
        ]);
    }

    /**
     * Store a newly created job requisition in storage.
     */
    public function store(JobRequisitionRequest $request)
    {
        $this->authorize('create', JobRequisition::class);
        if (JobRequisition::whereDate('created_at', today())->count() >= 9999) {
            return redirect()->back()->with('error', 'Requisition Limit Reached Try again tomorrow');
        }
        $data = $request->validated();
        $requisition = JobRequisition::create($data + [
            'requisition_code' => $this->generateRequisitionCode(),
            'requested_by' => request()->user()->id,
        ]);

        event(new JobRequisitionCreated($requisition));

        return redirect()->route('dashboard.job-requisitions.index')
            ->with('success', 'Job requisition created successfully.');
    }

    /**
     * Display the specified job requisition.
     */
    public function show(JobRequisition $jobRequisition)
    {
        $this->authorize('view', $jobRequisition);
        $jobRequisition->load(['department', 'jobTitle', 'requester', 'company', 'employmentType']);

        return Inertia::render('dashboard/job-requisitions/show', [
            'requisition' => (new JobRequisitionResource($jobRequisition))->resolve(),
        ]);
    }

    /**
     * Show the form for editing the specified job requisition.
     */
    public function edit(JobRequisition $jobRequisition)
    {
        $this->authorize('update', $jobRequisition);
        $jobRequisition->load(['department', 'jobTitle', 'requester', 'company', 'employmentType']);
        $company = request()->user()->activeCompany;

        $departments = Department::all();
        $jobTitles = JobTitle::all();

        return Inertia::render('dashboard/job-requisitions/edit', [
            'requisition' => (new JobRequisitionResource($jobRequisition))->resolve(),
            'departments' => $departments,
            'jobTitles' => $jobTitles,
            'employmentTypes' => $company?->employmentTypes,
        ]);
    }

    /**
     * Update the specified job requisition in storage.
     */
    public function update(JobRequisitionRequest $request, JobRequisition $jobRequisition)
    {
        $this->authorize('update', $jobRequisition);
        $data = $request->validated();
        $jobRequisition->fill($data);

        if ($jobRequisition->isDirty('job_title_id')) {
            JobPosting::where('job_requisition_id', $jobRequisition->id)
                ->whereIn('status', [JobPostingStatus::DRAFT, JobPostingStatus::OPEN])
                ->update(['job_title_id' => $data['job_title_id']]);
        }

        $jobRequisition->save();

        return redirect()->back()->with('success', 'Job requisition updated successfully.');
    }

    /**
     * Remove the specified job requisition from storage.
     */
    public function destroy(JobRequisition $jobRequisition)
    {
        $this->authorize('delete', $jobRequisition);

        $jobRequisition->delete();

        return redirect()->route('dashboard.job-requisitions.index')
            ->with('success', 'Job requisition deleted successfully.');
    }

    /**
     * Generate a unique requisition code.
     */
    private function generateRequisitionCode(): string
    {
        $companyId = request()->user()->active_company_id;
        $prefix = 'CMP'.'_'.$companyId.'_'.now()->format('Y-m-d').'JR-';
        $lastRequisition = JobRequisition::where('requisition_code', 'like', $prefix.'%')
            ->orderBy('id', 'desc')
            ->first();

        if ($lastRequisition) {
            $lastNumber = (int) str_replace($prefix, '', $lastRequisition->requisition_code);
            $newNumber = $lastNumber + 1;
        } else {
            $newNumber = 1;
        }

        return $prefix.str_pad($newNumber, 4, '0', STR_PAD_LEFT);
    }
}
