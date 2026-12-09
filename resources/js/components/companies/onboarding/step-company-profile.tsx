import * as React from 'react';
import { router } from '@inertiajs/react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import InputError from '@/components/input-error';
import { useLanguage } from '@/hooks/use-language';
import { cn } from '@/lib/utils';
import { type Company } from '@/types/companies';
import { type OnboardingPresets } from '@/types/onboarding';
import {
    ArrowRight,
    Building2,
    Check,
    ImagePlus,
    Mail,
    MapPin,
    Phone,
    Sparkles,
    Wand2,
    X,
} from 'lucide-react';

interface StepCompanyProfileProps {
    company: Company | null;
    presets: OnboardingPresets;
    userId: number;
}

export default function StepCompanyProfile({ company, presets, userId }: StepCompanyProfileProps) {
    const { t, isRTL } = useLanguage();
    const storageKey = `drexsta_onboarding_step1_${userId}_${company?.id ?? 'new'}`;

    const loadDraft = () => {
        if (typeof window === 'undefined') return null;
        try {
            const raw = window.localStorage.getItem(storageKey);
            return raw ? JSON.parse(raw) : null;
        } catch {
            return null;
        }
    };

    const draft = React.useMemo(loadDraft, [storageKey]);

    const [name, setName] = React.useState<string>(company?.name ?? draft?.name ?? '');
    const [industry, setIndustry] = React.useState<string>(company?.industry ?? draft?.industry ?? '');
    const [email, setEmail] = React.useState<string>(company?.email ?? draft?.email ?? '');
    const [phone, setPhone] = React.useState<string>(company?.phone ?? draft?.phone ?? '');
    const [address, setAddress] = React.useState<string>(company?.address ?? draft?.address ?? '');
    const [description, setDescription] = React.useState<string>(company?.description ?? draft?.description ?? '');
    const [logoFile, setLogoFile] = React.useState<File | null>(null);
    const [logoPreview, setLogoPreview] = React.useState<string>(company?.logo_url ?? '');
    const [processing, setProcessing] = React.useState(false);
    const [errors, setErrors] = React.useState<Record<string, string>>({});

    // Persist draft keystrokes locally until submitted
    React.useEffect(() => {
        if (typeof window === 'undefined') return;
        try {
            window.localStorage.setItem(
                storageKey,
                JSON.stringify({ name, industry, email, phone, address, description })
            );
        } catch {
            // ignore storage quota errors
        }
    }, [storageKey, name, industry, email, phone, address, description]);

    // Derived domain slug from company name for smart email suggestions
    const domainSlug = React.useMemo(() => {
        const cleaned = name
            .toLowerCase()
            .replace(/[^a-z0-9]/g, '')
            .slice(0, 24);
        return cleaned ? `${cleaned}.com` : '';
    }, [name]);

    const emailSuggestions = React.useMemo(() => {
        if (!domainSlug) return [];
        return (presets.email_prefixes || ['contact', 'info', 'hr', 'admin']).map(
            (prefix) => `${prefix}@${domainSlug}`
        );
    }, [domainSlug, presets.email_prefixes]);

    const matchedIndustryPreset = React.useMemo(() => {
        const lower = industry.toLowerCase();
        return (
            presets.industries.find(
                (item) => item.name.toLowerCase() === lower || item.key.toLowerCase() === lower
            ) ?? presets.industries.find((item) => item.key === 'general')
        );
    }, [industry, presets.industries]);

    const descriptionSuggestions = React.useMemo(() => {
        const companyLabel = name.trim() || 'Our company';
        const templates = matchedIndustryPreset?.templates ?? [];
        return templates.map((tpl) => tpl.replace(/\{company\}/g, companyLabel));
    }, [matchedIndustryPreset, name]);

    const companyInitials = React.useMemo(() => {
        return (
            name
                .trim()
                .split(/\s+/)
                .map((part) => part[0])
                .filter(Boolean)
                .slice(0, 2)
                .join('')
                .toUpperCase() || 'CO'
        );
    }, [name]);

    const handleLogoChange = (e: React.ChangeEvent<HTMLInputElement>) => {
        const file = e.target.files?.[0];
        if (!file) return;
        setLogoFile(file);
        const objectUrl = URL.createObjectURL(file);
        setLogoPreview(objectUrl);
    };

    const handleSubmit = (e: React.FormEvent) => {
        e.preventDefault();
        setProcessing(true);
        setErrors({});

        const url = company
            ? route('companies.onboarding.save-company', { company: company.slug })
            : route('companies.onboarding.save-company');

        router.post(
            url,
            {
                name,
                industry,
                email: email || null,
                phone: phone || null,
                address: address || null,
                description: description || null,
                logo_image: logoFile,
                is_active: true,
            },
            {
                forceFormData: true,
                preserveScroll: true,
                onSuccess: () => {
                    if (typeof window !== 'undefined') {
                        window.localStorage.removeItem(storageKey);
                    }
                },
                onError: (err) => {
                    setErrors(err as Record<string, string>);
                },
                onFinish: () => {
                    setProcessing(false);
                },
            }
        );
    };

    return (
        <form onSubmit={handleSubmit} className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-start">
                {/* Main Form Column (2/3) */}
                <div className="lg:col-span-2 space-y-6">
                    {/* Identity & Industry Card */}
                    <Card className="rounded-2xl border-border/80 shadow-xs">
                        <CardHeader className="pb-4 border-b border-border/60">
                            <div className="flex items-center justify-between gap-2">
                                <div>
                                    <CardTitle className="text-lg font-bold flex items-center gap-2">
                                        <Building2 className="h-5 w-5 text-foreground" />
                                        {t('onboarding.step1.title', 'Company Identity & Sector')}
                                    </CardTitle>
                                    <CardDescription className="text-xs mt-1">
                                        {t(
                                            'onboarding.step1.subtitle',
                                            'Choose an industry preset to unlock tailored departments, roles, and job titles in the next steps.'
                                        )}
                                    </CardDescription>
                                </div>
                                <Badge variant="secondary" className="text-[11px] shrink-0">
                                    {t('onboarding.required', 'Required')}
                                </Badge>
                            </div>
                        </CardHeader>

                        <CardContent className="pt-5 space-y-5">
                            {/* Company Name */}
                            <div className="space-y-2">
                                <Label htmlFor="company-name" className="text-xs font-semibold">
                                    {t('companies.companyName', 'Company Name')} <span className="text-destructive">*</span>
                                </Label>
                                <Input
                                    id="company-name"
                                    value={name}
                                    onChange={(e) => setName(e.target.value)}
                                    placeholder={t('onboarding.step1.namePlaceholder', 'e.g. Acme Holdings Inc.')}
                                    required
                                    autoFocus
                                    className="h-10"
                                />
                                <InputError message={errors.name} />
                            </div>

                            {/* Industry Quick-Pick Grid + Custom Input */}
                            <div className="space-y-2.5">
                                <div className="flex items-center justify-between">
                                    <Label htmlFor="company-industry" className="text-xs font-semibold">
                                        {t('companies.industry', 'Industry / Sector')}{' '}
                                        <span className="text-destructive">*</span>
                                    </Label>
                                    <span className="text-[11px] text-muted-foreground flex items-center gap-1">
                                        <Sparkles className="h-3 w-3" />
                                        {t('onboarding.clickToSelectOrType', 'Click a sector or type your own')}
                                    </span>
                                </div>

                                <div className="flex flex-wrap gap-1.5">
                                    {presets.industries.map((item) => {
                                        const selected = industry.toLowerCase() === item.name.toLowerCase();
                                        return (
                                            <button
                                                key={item.key}
                                                type="button"
                                                onClick={() => setIndustry(item.name)}
                                                className={cn(
                                                    'inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all cursor-pointer',
                                                    selected
                                                        ? 'bg-primary text-primary-foreground border-primary shadow-2xs'
                                                        : 'bg-muted/40 hover:bg-muted text-foreground border-border/70'
                                                )}
                                            >
                                                {selected && <Check className="h-3 w-3 shrink-0" />}
                                                <span>{item.name}</span>
                                            </button>
                                        );
                                    })}
                                </div>

                                <Input
                                    id="company-industry"
                                    value={industry}
                                    onChange={(e) => setIndustry(e.target.value)}
                                    placeholder={t('companies.industryPlaceholder', 'Or type a custom industry...')}
                                    required
                                    className="h-10"
                                />
                                <InputError message={errors.industry} />
                            </div>

                            {/* Description with 1-click Smart Generator */}
                            <div className="space-y-2.5">
                                <div className="flex items-center justify-between gap-2">
                                    <Label htmlFor="company-description" className="text-xs font-semibold">
                                        {t('companies.description', 'Company Overview')}
                                    </Label>
                                    {descriptionSuggestions.length > 0 && (
                                        <span className="text-[11px] text-muted-foreground flex items-center gap-1">
                                            <Wand2 className="h-3 w-3" />
                                            {t('onboarding.step1.smartTemplates', '1-click bio suggestions')}
                                        </span>
                                    )}
                                </div>

                                {descriptionSuggestions.length > 0 && (
                                    <div className="space-y-1.5">
                                        {descriptionSuggestions.map((suggestion, idx) => (
                                            <button
                                                key={idx}
                                                type="button"
                                                onClick={() => setDescription(suggestion)}
                                                className={cn(
                                                    'w-full text-left rtl:text-right p-2.5 rounded-xl border text-xs leading-relaxed transition-all cursor-pointer flex items-start gap-2',
                                                    description === suggestion
                                                        ? 'bg-secondary border-foreground/30 font-medium text-foreground'
                                                        : 'bg-muted/30 hover:bg-muted/60 border-border/60 text-muted-foreground hover:text-foreground'
                                                )}
                                            >
                                                <Wand2 className="h-3.5 w-3.5 shrink-0 mt-0.5 text-foreground/70" />
                                                <span>{suggestion}</span>
                                            </button>
                                        ))}
                                    </div>
                                )}

                                <Textarea
                                    id="company-description"
                                    value={description}
                                    onChange={(e) => setDescription(e.target.value)}
                                    rows={3}
                                    placeholder={t(
                                        'companies.descriptionPlaceholder',
                                        'Brief summary of what your company does...'
                                    )}
                                />
                                <InputError message={errors.description} />
                            </div>
                        </CardContent>
                    </Card>

                    {/* Contact & Location Card */}
                    <Card className="rounded-2xl border-border/80 shadow-xs">
                        <CardHeader className="pb-4 border-b border-border/60">
                            <CardTitle className="text-base font-bold">
                                {t('companies.contactInfo', 'Contact & Headquarters')}
                            </CardTitle>
                            <CardDescription className="text-xs">
                                {t('onboarding.step1.contactSubtitle', 'Optional contact details with smart domain suggestions.')}
                            </CardDescription>
                        </CardHeader>

                        <CardContent className="pt-5 space-y-5">
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                {/* Official Email + Smart Domain Chips */}
                                <div className="space-y-2">
                                    <Label htmlFor="company-email" className="text-xs font-semibold flex items-center gap-1.5">
                                        <Mail className="h-3.5 w-3.5 text-muted-foreground" />
                                        {t('companies.email', 'Official Email')}
                                    </Label>
                                    <Input
                                        id="company-email"
                                        type="email"
                                        value={email}
                                        onChange={(e) => setEmail(e.target.value)}
                                        placeholder="contact@company.com"
                                        className="h-10"
                                    />
                                    {emailSuggestions.length > 0 && (
                                        <div className="flex flex-wrap gap-1 pt-0.5">
                                            {emailSuggestions.slice(0, 4).map((suggestedEmail) => (
                                                <button
                                                    key={suggestedEmail}
                                                    type="button"
                                                    onClick={() => setEmail(suggestedEmail)}
                                                    className={cn(
                                                        'px-2 py-0.5 rounded-md text-[11px] border transition-colors cursor-pointer',
                                                        email === suggestedEmail
                                                            ? 'bg-primary text-primary-foreground border-primary'
                                                            : 'bg-muted/40 hover:bg-muted text-muted-foreground hover:text-foreground border-border/60'
                                                    )}
                                                >
                                                    {suggestedEmail}
                                                </button>
                                            ))}
                                        </div>
                                    )}
                                    <InputError message={errors.email} />
                                </div>

                                {/* Phone */}
                                <div className="space-y-2">
                                    <Label htmlFor="company-phone" className="text-xs font-semibold flex items-center gap-1.5">
                                        <Phone className="h-3.5 w-3.5 text-muted-foreground" />
                                        {t('companies.phone', 'Phone Number')}
                                    </Label>
                                    <Input
                                        id="company-phone"
                                        type="tel"
                                        value={phone}
                                        onChange={(e) => setPhone(e.target.value)}
                                        placeholder="+1 (555) 000-0000"
                                        className="h-10"
                                    />
                                    <InputError message={errors.phone} />
                                </div>
                            </div>

                            {/* Address + Quick Presets */}
                            <div className="space-y-2">
                                <Label htmlFor="company-address" className="text-xs font-semibold flex items-center gap-1.5">
                                    <MapPin className="h-3.5 w-3.5 text-muted-foreground" />
                                    {t('companies.address', 'Headquarters / Location')}
                                </Label>
                                <Input
                                    id="company-address"
                                    value={address}
                                    onChange={(e) => setAddress(e.target.value)}
                                    placeholder={t('companies.addressPlaceholder', 'Street, Building, City, Country')}
                                    className="h-10"
                                />
                                {presets.address_suggestions?.length > 0 && (
                                    <div className="flex flex-wrap gap-1.5 pt-0.5">
                                        {presets.address_suggestions.map((addr) => (
                                            <button
                                                key={addr}
                                                type="button"
                                                onClick={() => setAddress(addr)}
                                                className="px-2.5 py-0.5 rounded-md text-[11px] bg-muted/40 hover:bg-muted text-muted-foreground hover:text-foreground border border-border/60 transition-colors cursor-pointer"
                                            >
                                                {addr}
                                            </button>
                                        ))}
                                    </div>
                                )}
                                <InputError message={errors.address} />
                            </div>
                        </CardContent>
                    </Card>
                </div>

                {/* Right Column: Live Workspace Preview & Logo Upload (1/3) */}
                <div className="space-y-6 lg:sticky lg:top-36">
                    <Card className="rounded-2xl border-border/80 shadow-xs overflow-hidden">
                        <CardHeader className="pb-3 border-b border-border/60 bg-muted/30">
                            <CardTitle className="text-sm font-bold">
                                {t('onboarding.step1.previewTitle', 'Brand & Live Preview')}
                            </CardTitle>
                            <CardDescription className="text-xs">
                                {t('onboarding.step1.previewSubtitle', 'How your company appears across the platform.')}
                            </CardDescription>
                        </CardHeader>

                        <CardContent className="p-5 space-y-5">
                            {/* Live Preview Card */}
                            <div className="p-4 rounded-xl border border-border/80 bg-background space-y-3">
                                <div className="flex items-center gap-3">
                                    <div className="h-12 w-12 rounded-xl border border-border/80 bg-primary text-primary-foreground flex items-center justify-center font-bold text-base overflow-hidden shrink-0">
                                        {logoPreview ? (
                                            <img
                                                src={logoPreview}
                                                alt={name || 'Company logo'}
                                                className="h-full w-full object-cover"
                                            />
                                        ) : (
                                            companyInitials
                                        )}
                                    </div>
                                    <div className="min-w-0 flex-1">
                                        <p className="text-sm font-bold text-foreground truncate">
                                            {name.trim() || t('onboarding.step1.untitledCompany', 'Your Company Name')}
                                        </p>
                                        <p className="text-xs text-muted-foreground truncate">
                                            {industry.trim() || t('onboarding.step1.noSectorYet', 'Select an industry')}
                                        </p>
                                    </div>
                                </div>

                                {description && (
                                    <p className="text-xs text-muted-foreground line-clamp-3 leading-relaxed border-t border-border/50 pt-2.5">
                                        {description}
                                    </p>
                                )}
                            </div>

                            {/* Logo Upload Drop/Button */}
                            <div className="space-y-2">
                                <Label className="text-xs font-semibold">
                                    {t('companies.companyLogo', 'Company Logo (Optional)')}
                                </Label>

                                <div className="flex items-center gap-2">
                                    <label className="flex-1 flex items-center justify-center gap-2 h-10 px-3 rounded-xl border border-dashed border-border hover:border-foreground/40 hover:bg-muted/40 text-xs font-medium text-foreground cursor-pointer transition-colors">
                                        <ImagePlus className="h-4 w-4 text-muted-foreground" />
                                        <span>
                                            {logoPreview
                                                ? t('companies.changeLogo', 'Change Logo')
                                                : t('companies.uploadLogo', 'Upload Logo')}
                                        </span>
                                        <input
                                            type="file"
                                            accept="image/png,image/jpeg,image/jpg,image/webp"
                                            onChange={handleLogoChange}
                                            className="sr-only"
                                        />
                                    </label>

                                    {logoPreview && (
                                        <Button
                                            type="button"
                                            variant="outline"
                                            size="icon"
                                            className="h-10 w-10 shrink-0 rounded-xl"
                                            onClick={() => {
                                                setLogoFile(null);
                                                setLogoPreview('');
                                            }}
                                        >
                                            <X className="h-4 w-4" />
                                        </Button>
                                    )}
                                </div>
                                <p className="text-[11px] text-muted-foreground">
                                    {t('companies.logoDescription', 'PNG, JPG or WebP up to 5MB.')}
                                </p>
                                <InputError message={errors.logo_image} />
                            </div>

                            {/* What gets auto-created notice */}
                            <div className="p-3.5 rounded-xl bg-muted/50 border border-border/60 space-y-1.5 text-xs">
                                <p className="font-semibold text-foreground flex items-center gap-1.5">
                                    <Sparkles className="h-3.5 w-3.5" />
                                    {t('onboarding.step1.autoProvisionTitle', 'Auto-Provisioned Next')}
                                </p>
                                <p className="text-[11px] text-muted-foreground leading-relaxed">
                                    {t(
                                        'onboarding.step1.autoProvisionDesc',
                                        'Saving this step automatically creates 6 recommended enterprise roles, approval abilities, and workflow policies ready for customization.'
                                    )}
                                </p>
                            </div>
                        </CardContent>
                    </Card>
                </div>
            </div>

            {/* Sticky / Responsive Bottom Action Bar */}
            <div className="sticky bottom-0 z-20 -mx-4 sm:mx-0 px-4 py-3.5 sm:p-4 bg-background/95 sm:bg-card/95 backdrop-blur-md border-t sm:border border-border/80 sm:rounded-2xl flex items-center justify-between gap-4 shadow-xs">
                <div className="text-xs text-muted-foreground hidden sm:block">
                    {company
                        ? t('onboarding.updatingSavedCompany', 'Updating saved company profile')
                        : t('onboarding.step1Hint', 'Step 1 of 6 • Creates company & default roles')}
                </div>
                <Button
                    type="submit"
                    disabled={processing || !name.trim() || !industry.trim()}
                    className="ml-auto gap-2 px-6 h-10 font-semibold"
                >
                    <span>
                        {processing
                            ? t('companies.saving', 'Saving...')
                            : company
                              ? t('onboarding.saveAndContinue', 'Save & Continue')
                              : t('onboarding.createAndContinue', 'Create Company & Continue')}
                    </span>
                    <ArrowRight className={cn('h-4 w-4', isRTL && 'rotate-180')} />
                </Button>
            </div>
        </form>
    );
}
