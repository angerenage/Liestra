test_display_mock_dep = declare_dependency(sources : files('base/display.c'))
test_heap_hooks_mock_dep = declare_dependency(sources : files('base/heap_hooks.c'))
test_syscall_dispatch_mock_dep = declare_dependency(sources : files('core/syscall_dispatch.c'))

core_mock_sources = files(
	'base/heap.c',
	'hal/cache.c',
	'hal/clock.c',
	'hal/cpu.c',
	'hal/hcf.c',
	'hal/interrupts.c',
	'hal/iommu.c',
	'hal/paging.c',
	'hal/userspace.c',
	'kernel/boot.c',
)
if platform == 'pc_x86_64'
	core_mock_sources += files('base/io_port.c', 'hal/io_port.c')
endif

test_core_mocks_dep = declare_dependency(
	sources : core_mock_sources,
	dependencies : [test_display_mock_dep, test_heap_hooks_mock_dep],
)
