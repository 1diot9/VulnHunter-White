import { cn } from '@/lib/utils'

export default function BrandLogo({ className, labelClassName }: { className?: string; labelClassName?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-2 whitespace-nowrap', className)}>
      <img src="/logo.svg" alt="" width={28} height={28} className="size-7 rounded-md" />
      <span className={labelClassName}>VulnHunter-White</span>
    </span>
  )
}
