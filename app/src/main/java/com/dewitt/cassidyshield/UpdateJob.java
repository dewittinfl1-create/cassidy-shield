package com.dewitt.cassidyshield;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;

/** Daily persisted auto-update of the blocklists. */
public class UpdateJob extends JobService {

    private static final int JOB_ID = 4201;

    static void schedule(Context ctx) {
        try {
            JobScheduler js = ctx.getSystemService(JobScheduler.class);
            if (js == null) return;
            JobInfo info = new JobInfo.Builder(JOB_ID,
                    new ComponentName(ctx, UpdateJob.class))
                    .setPeriodic(24 * 60 * 60 * 1000L)
                    .setPersisted(true)
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .build();
            js.schedule(info);
        } catch (Throwable ignored) {
        }
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        Thread t = new Thread(() -> {
            try {
                Lists lists = ShieldVpnService.sharedLists(this);
                lists.updateAll(null);
            } catch (Throwable ignored) {
            } finally {
                try { jobFinished(params, false); }
                catch (Throwable ignored) { }
            }
        }, "shield-list-update");
        t.setDaemon(true);
        t.start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }
}
